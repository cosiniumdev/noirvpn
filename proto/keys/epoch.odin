// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package keys

import "core:mem"
import "noir:proto/ossl"

// Epoch key schedule. Each direction has a chain of
// epoch keys E1, E2, ... E1 comes from the exporter. From E(i):
//
//   data key   K(i)   = ExpandLabel(E(i), "data_key", key_len)
//   data IV    IV(i)  = ExpandLabel(E(i), "data_iv", 12)
//   next       E(i+1) = ExpandLabel(E(i), "datakey upd", len(E(i)))
//
// The length of E selects the hash: 32 bytes is SHA-256 (`aead-epoch`), 48 bytes is
// SHA-384 (`aead-epoch-sha384`).
//
// The FIPS chain (`aead-epoch-fips`, `Epoch_Hash.Kbkdf_Sha384`) has
// 48-byte keys and uses KBKDF (`fips_kdf`):
//
//   data key   K(i)   = KDF(E(i), "data_key", 32)
//   nonce salt S(i)   = KDF(E(i), "data_salt", 4)      in iv[0:4]; iv[4:12] stays zero
//   next       E(i+1) = KDF(E(i), "datakey upd", 48)
//
// A used E is wiped when the next one is generated, so a later memory leak cannot
// reveal older traffic.

EPOCH_IV_LEN :: 12
// Largest epoch number. 0 is never valid.
EPOCH_MAX :: 65535
// Keys precomputed ahead of the current receive epoch.
EPOCH_FUTURE :: 4
// Highest epoch a receiver accepts as a "future" epoch.
EPOCH_FUTURE_MAX :: EPOCH_MAX - EPOCH_FUTURE - 1
// A sender should ask for a renegotiation when its epoch gets here (6.4).
EPOCH_REKEY_AT :: 0xF000
// Receive slots: current, retiring, and the future keys.
EPOCH_SLOTS :: EPOCH_FUTURE + 2

// HKDF-Expand with the `ovpn ` info prefix. `secret` is
// 32 bytes (SHA-256) or 48 bytes (SHA-384), `label` 1 to 250, `context` up to 255.
// Fills all of `out`.
expand_label :: proc "contextless" (secret: []u8, label: string, context_bytes: []u8, out: []u8) -> bool {
	alg := ossl.Hmac_Alg.SHA384 if len(secret) == EPOCH_KEY_LEN_SHA384 else ossl.Hmac_Alg.SHA256
	if !epoch_key_len_ok(len(secret)) || len(label) < 1 || len(label) > 250 || len(context_bytes) > 255 || len(out) == 0 {
		return false
	}
	info: [2 + 1 + 5 + 250 + 1 + 255]u8
	n := expand_label_info(info[:], label, context_bytes, len(out))
	return ossl.hkdf_expand(alg, secret, info[:n], out)
}

@(private)
epoch_key_len_ok :: proc "contextless" (n: int) -> bool {
	return n == EPOCH_KEY_LEN || n == EPOCH_KEY_LEN_SHA384
}

// Writes the ExpandLabel info block, returns its length:
//   out_len (u16 BE), 5 + len(label), "ovpn ", label, len(context), context
// `buf` needs 2 + 1 + 5 + len(label) + 1 + len(context) bytes.
expand_label_info :: proc "contextless" (buf: []u8, label: string, context_bytes: []u8, out_len: int) -> int {
	buf[0] = u8(out_len >> 8)
	buf[1] = u8(out_len)
	buf[2] = u8(5 + len(label))
	prefix := "ovpn "
	n := 3
	n += copy(buf[n:], prefix)
	n += copy(buf[n:], label)
	buf[n] = u8(len(context_bytes))
	n += 1
	n += copy(buf[n:], context_bytes)
	return n
}

// Prefix of every KBKDF label of the FIPS chain (10 bytes).
FIPS_LABEL_PREFIX :: "noir fips "
// Size of the nonce salt S(i) of the FIPS chain.
FIPS_SALT_LEN :: 4

// KBKDF of the FIPS chain: KBKDF-CTR-HMAC-SHA384(E, FIPS_LABEL_PREFIX + label),
// no context. In FIPS mode the provider must mark the derivation as approved.
fips_kdf :: proc "contextless" (e: []u8, label: string, out: []u8) -> Error {
	buf: [len(FIPS_LABEL_PREFIX) + 16]u8
	if len(label) > 16 {
		return .Bad_Argument
	}
	n := copy(buf[:], FIPS_LABEL_PREFIX)
	n += copy(buf[n:], label)
	ok, ind := ossl.kbkdf_sha384(e, buf[:n], out)
	if !ok {
		return .Crypto
	}
	if ind == 0 || (ind != 1 && ossl.fips_mode()) {
		mem.zero_explicit(raw_data(out), len(out))
		return .Not_Approved
	}
	return .None
}

// One epoch of one direction: the chain key and what comes out of it.
Epoch_Key :: struct {
	epoch:   u16, // 0: the slot is unused
	key_len: u8,
	e_len:   u8, // 32 or 48: the first e_len bytes of `e`
	chain:   Epoch_Hash,
	e:       [EPOCH_KEY_MAX]u8, // E(epoch); wiped once the next epoch exists
	key:     [MAX_KEY_LEN]u8, // K(epoch); the first key_len bytes
	iv:      [EPOCH_IV_LEN]u8, // IV(epoch); the FIPS chain: the salt S(epoch) in iv[0:4]
}

epoch_key_wipe :: proc "contextless" (k: ^Epoch_Key) {
	mem.zero_explicit(k, size_of(Epoch_Key))
}

// Sets `k` to `epoch` with chain key `e`, and derives its key and IV (salt). The
// HKDF chains follow from len(e); `kbkdf` selects the FIPS chain (48-byte `e`,
// 32-byte key).
epoch_key_set :: proc "contextless" (k: ^Epoch_Key, epoch: u16, e: []u8, key_len: int, kbkdf := false) -> Error {
	if epoch == 0 || !epoch_key_len_ok(len(e)) || (key_len != 16 && key_len != 32) {
		return .Bad_Argument
	}
	if kbkdf && (len(e) != EPOCH_KEY_LEN_SHA384 || key_len != 32) {
		return .Bad_Argument
	}
	k^ = {}
	k.epoch = epoch
	k.key_len = u8(key_len)
	k.e_len = u8(len(e))
	copy(k.e[:], e)
	if kbkdf {
		k.chain = .Kbkdf_Sha384
		err := fips_kdf(k.e[:len(e)], "data_key", k.key[:key_len])
		if err == .None {
			err = fips_kdf(k.e[:len(e)], "data_salt", k.iv[:FIPS_SALT_LEN])
		}
		if err != .None {
			epoch_key_wipe(k)
		}
		return err
	}
	k.chain = .Sha384 if len(e) == EPOCH_KEY_LEN_SHA384 else .Sha256
	if !expand_label(k.e[:len(e)], "data_key", nil, k.key[:key_len]) || !expand_label(k.e[:len(e)], "data_iv", nil, k.iv[:]) {
		epoch_key_wipe(k)
		return .Crypto
	}
	return .None
}

// Generates epoch `from.epoch + 1` in `to` and wipes the chain key of `from` (its
// key and IV stay: it may still be needed to open late packets).
epoch_key_step :: proc "contextless" (from, to: ^Epoch_Key) -> Error {
	if from.epoch == EPOCH_MAX {
		return .Epoch_Exhausted
	}
	next: [EPOCH_KEY_MAX]u8
	e_len := int(from.e_len)
	defer mem.zero_explicit(&next, size_of(next))
	kbkdf := from.chain == .Kbkdf_Sha384
	if kbkdf {
		if err := fips_kdf(from.e[:e_len], "datakey upd", next[:e_len]); err != .None {
			return err
		}
	} else if !expand_label(from.e[:e_len], "datakey upd", nil, next[:e_len]) {
		return .Crypto
	}
	key_len := int(from.key_len)
	epoch := from.epoch + 1
	mem.zero_explicit(&from.e, size_of(from.e))
	return epoch_key_set(to, epoch, next[:e_len], key_len, kbkdf)
}

// --- Send side ---

// Starts the send chain at epoch 1 from E1.
epoch_send_init :: proc "contextless" (k: ^Epoch_Key, e1: []u8, key_len: int, kbkdf := false) -> Error {
	return epoch_key_set(k, 1, e1, key_len, kbkdf)
}

// Moves the send chain to epoch `to` (one step per epoch, in place). `to` must
// be above the current epoch. On error the key is wiped: stop using the sender.
epoch_send_advance :: proc "contextless" (k: ^Epoch_Key, to: u16) -> Error {
	if to <= k.epoch {
		return .Bad_Epoch
	}
	for k.epoch < to {
		if err := epoch_key_step(k, k); err != .None {
			epoch_key_wipe(k)
			return err
		}
	}
	return .None
}

// --- Receive side ---

// What a received epoch number means.
Epoch_Class :: enum {
	Drop, // 0, or unknown
	Current,
	Retiring, // the previous epoch, kept for late packets
	Future, // one of the precomputed keys
}

// Receive keys of one key id: current epoch, retiring one, up to 4 future ones.
// The fixed array lets package crypt keep AEAD contexts at the same indices.
// A slot with epoch 0 is empty.
Epoch_Recv :: struct {
	slots:   [EPOCH_SLOTS]Epoch_Key,
	current: int, // slot index
	retiring: int, // slot index, or -1
}

// Which slots changed, so the caller can keep its own per-slot state in step.
Epoch_Change :: struct {
	freed:  bit_set[0 ..< EPOCH_SLOTS; u8], // key wiped: destroy what you built from it
	filled: bit_set[0 ..< EPOCH_SLOTS; u8], // new key: build contexts for it, empty replay state
}

// Starts the receive chain: epoch 1 is current, 2 to 5 are future keys.
// Returns the filled slots (all five).
epoch_recv_init :: proc "contextless" (r: ^Epoch_Recv, e1: []u8, key_len: int, kbkdf := false) -> (change: Epoch_Change, err: Error) {
	r^ = {}
	r.retiring = -1
	if err = epoch_send_init(&r.slots[0], e1, key_len, kbkdf); err != .None {
		return {}, err
	}
	r.current = 0
	change.filled += {0}
	err = epoch_recv_fill(r, &change)
	if err != .None {
		epoch_recv_wipe(r)
		return {}, err
	}
	return change, .None
}

epoch_recv_wipe :: proc "contextless" (r: ^Epoch_Recv) {
	mem.zero_explicit(r, size_of(Epoch_Recv))
	r.retiring = -1
}

// Finds the slot for epoch `e`. Changes nothing.
//
//   0                                          -> Drop
//   current epoch                              -> Current
//   retiring epoch                             -> Retiring
//   current < e <= current + 4 and e <= 65530  -> Future
//   anything else                              -> Drop
epoch_recv_lookup :: proc "contextless" (r: ^Epoch_Recv, e: u16) -> (slot: int, class: Epoch_Class) {
	cur := r.slots[r.current].epoch
	if e == 0 || cur == 0 {
		return -1, .Drop // epoch 0 is never valid; cur == 0 means a wiped receiver
	}
	if e == cur {
		return r.current, .Current
	}
	if r.retiring >= 0 && e == r.slots[r.retiring].epoch {
		return r.retiring, .Retiring
	}
	if e <= cur || e > EPOCH_FUTURE_MAX || e - cur > EPOCH_FUTURE {
		return -1, .Drop
	}
	for i in 0 ..< EPOCH_SLOTS {
		if r.slots[i].epoch == e {
			return i, .Future
		}
	}
	return -1, .Drop
}

// A packet of a future epoch passed its tag check (steps 1 to 4):
// 1. The slot for `e` becomes current.
// 2. The old current becomes retiring (the old retiring key is wiped).
// 3. Skipped epochs are wiped.
// 4. The future window is refilled to e + 4.
// `e` must be a `.Future` epoch.
// On error the receiver is wiped and unusable.
epoch_recv_promote :: proc "contextless" (r: ^Epoch_Recv, e: u16) -> (change: Epoch_Change, err: Error) {
	slot, class := epoch_recv_lookup(r, e)
	if class != .Future {
		return {}, .Bad_Epoch
	}
	old_cur := r.slots[r.current].epoch
	if r.retiring >= 0 {
		epoch_key_wipe(&r.slots[r.retiring])
		change.freed += {r.retiring}
	}
	r.retiring = r.current
	r.current = slot
	// Epochs between the old and the new current are skipped for good.
	for i in 0 ..< EPOCH_SLOTS {
		ep := r.slots[i].epoch
		if ep > old_cur && ep < e {
			epoch_key_wipe(&r.slots[i])
			change.freed += {i}
		}
	}
	if err = epoch_recv_fill(r, &change); err != .None {
		epoch_recv_wipe(r)
		return {}, err
	}
	return change, .None
}

// Derives future keys until the window reaches current + 4 (at most epoch
// 65535). Starts from the slot with the highest epoch (it still has its
// chain key).
@(private)
epoch_recv_fill :: proc "contextless" (r: ^Epoch_Recv, change: ^Epoch_Change) -> Error {
	target := min(u32(r.slots[r.current].epoch) + EPOCH_FUTURE, EPOCH_MAX)
	for {
		lead := 0
		for i in 1 ..< EPOCH_SLOTS {
			if r.slots[i].epoch > r.slots[lead].epoch {
				lead = i
			}
		}
		if u32(r.slots[lead].epoch) >= target {
			return .None
		}
		empty := -1
		for i in 0 ..< EPOCH_SLOTS {
			if r.slots[i].epoch == 0 {
				empty = i
				break
			}
		}
		if empty < 0 {
			return .Bad_Argument // cannot happen: the window always fits in 6 slots
		}
		if err := epoch_key_step(&r.slots[lead], &r.slots[empty]); err != .None {
			return err
		}
		change.filled += {empty}
	}
}
