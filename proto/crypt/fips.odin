// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package crypt

import "base:intrinsics"
import "noir:proto/ossl"

// The FIPS packet (`aead-epoch-fips`):
//
//   | op/kid:1 | peer-id:3 | epoch:2 | counter:8 | ciphertext:n | tag:16 |
//   \____________________ AD (14 bytes) __________/
//
// nonce = salt(4) || counter(8)
//
// The AES-256-GCM context of the epoch key makes the counter (`ossl.aead_ctr_next`).
// The first counter of an epoch is random, then it adds 1 for each packet and
// wraps at 2^64. Counter 0 is valid; epoch 0 is not.

FIPS_HEADROOM :: 14 // header(4) + epoch(2) + counter(8) before the payload
FIPS_TAILROOM :: 16 // the tag after the payload
FIPS_AD_LEN :: 14
// Packets of one epoch key after which the sender moves to the next epoch.
FIPS_EPOCH_PACKETS :: u64(1) << 32

// Seals `plain` as the next packet of `epoch`. The counter comes from the
// context in `kc` (`key_ctx_init_fips`). Writes
// `FIPS_HEADROOM + len(plain) + FIPS_TAILROOM` bytes to `out` and returns that
// length and the counter. `plain` may be `out[FIPS_HEADROOM:][:len(plain)]`
// (in place). A buffer error takes no counter.
fips_seal :: proc "contextless" (
	kc: ^Key_Ctx,
	key_id: u8,
	peer_id: u32,
	epoch: u16,
	plain: []u8,
	out: []u8,
) -> (
	n: int,
	counter: u64,
	err: Error,
) {
	if epoch == 0 {
		return 0, 0, .Bad_Packet_Id
	}
	n = FIPS_HEADROOM + len(plain) + FIPS_TAILROOM
	if len(out) < n {
		return 0, 0, .Buffer_Too_Small
	}
	body := out[FIPS_HEADROOM:][:len(plain)]
	tag := out[FIPS_HEADROOM + len(plain):n]
	if raw_data(plain) != raw_data(body) && overlaps(plain, out[:n]) {
		return 0, 0, .Buffer_Overlap
	}
	if err = put_header(out, key_id, peer_id); err != .None {
		return 0, 0, err
	}
	ok: bool
	if counter, ok = ossl.aead_ctr_next(&kc.ctr); !ok {
		return 0, 0, .Crypto
	}
	intrinsics.unaligned_store((^u16be)(&out[4]), u16be(epoch))
	intrinsics.unaligned_store((^u64be)(&out[6]), u64be(counter))
	if !ossl.aead_ctr_seal(&kc.ctr, out[:FIPS_AD_LEN], plain, body, tag) {
		return 0, 0, .Crypto
	}
	return n, counter, .None
}

// The epoch and counter of a FIPS packet, if it is long enough to have them.
fips_peek :: proc "contextless" (pkt: []u8) -> (epoch: u16, counter: u64, ok: bool) {
	if len(pkt) < FIPS_AD_LEN {
		return 0, 0, false
	}
	epoch = u16(intrinsics.unaligned_load((^u16be)(&pkt[4])))
	counter = u64(intrinsics.unaligned_load((^u64be)(&pkt[6])))
	return epoch, counter, true
}

// Checks the tag and decrypts. `kc` must hold the key and salt of the packet's
// epoch. Returns the plaintext length; plaintext goes to `out[:n]`, which may be
// `pkt[FIPS_HEADROOM:]` (in place). Ignores the replay and epoch windows (see
// `Rx_Key`). On `.Bad_Tag` `out` is garbage.
fips_open :: proc "contextless" (kc: ^Key_Ctx, pkt: []u8, out: []u8) -> (n: int, err: Error) {
	if len(pkt) < FIPS_HEADROOM + FIPS_TAILROOM {
		return 0, .Too_Short
	}
	if _, herr := get_header(pkt); herr != .None {
		return 0, herr
	}
	if epoch, _, _ := fips_peek(pkt); epoch == 0 {
		return 0, .Unknown_Epoch
	}
	return fips_open_checked(kc, pkt, out)
}

// `fips_open` for a caller that has already checked the length, header and
// epoch (`Rx_Key` does).
@(private)
fips_open_checked :: #force_inline proc "contextless" (kc: ^Key_Ctx, pkt: []u8, out: []u8) -> (n: int, err: Error) {
	counter := u64(intrinsics.unaligned_load((^u64be)(&pkt[6])))
	n = len(pkt) - FIPS_HEADROOM - FIPS_TAILROOM
	if len(out) < n {
		return 0, .Buffer_Too_Small
	}
	body := pkt[FIPS_HEADROOM:][:n]
	tag := pkt[FIPS_HEADROOM + n:]
	if raw_data(out) != raw_data(body) && overlaps(pkt, out[:n]) {
		return 0, .Buffer_Overlap
	}
	if !ossl.aead_ctr_open(&kc.ctr, counter, pkt[:FIPS_AD_LEN], body, tag, out[:n]) {
		return 0, .Bad_Tag
	}
	return n, .None
}

// Is the `fips-indicator` of the context acceptable? 0 is never acceptable. In
// FIPS mode only 1 is: a provider that does not report the indicator is not
// the FIPS provider.
@(private)
indicator_ok :: proc "contextless" (kc: ^Key_Ctx) -> bool {
	ind := ossl.aead_ctr_indicator(&kc.ctr)
	return ind == 1 || (ind == -1 && !ossl.fips_mode())
}
