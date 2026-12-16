// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// AES-256-GCM with a nonce of a fixed field and a counter, for the FIPS data
// format: nonce = salt(4) || counter(8). The sender never gives a nonce. On
// OpenSSL the cipher context makes the counter (SP 800-38D 8.2.1), so in FIPS
// mode the nonce comes from inside the validated module.
//
//	seal                                          open
//	  aead_ctr_init(a, key, salt, .Seal)            aead_ctr_init(a, key, salt, .Open)
//	  aead_ctr_next(a) -> counter                   aead_ctr_open(a, counter, aad, ct, tag, pt)
//	  aead_ctr_seal(a, aad, pt, ct, tag)
//	  aead_ctr_indicator(a)  (after the first packet)
//
// Rules:
// - The first counter of a seal context is random. It adds 1 for each packet and
//   wraps from 2^64 - 1 to 0.
// - `aead_ctr_next` and `aead_ctr_seal` go in pairs: the packet header holds the
//   counter, and the header is part of `aad`.
// - One context for each key and direction, used by one thread at a time. Never
//   copy a context or make a second one for the same key: two contexts give the
//   same counters.
// - The AEAD override is never used here.
// - AWS-LC (a build that is never in FIPS mode) has no counter in its context,
//   so the counter is kept in `Aead_Ctr`, with a random start from the library.

AEAD_SALT_LEN :: 4
AEAD_COUNTER_LEN :: 8
AEAD_CTR_KEY_LEN :: 32

Aead_Ctr :: struct {
	lib:   Aead_Lib,
	dir:   Aead_Dir,
	armed: bool, // `aead_ctr_next` gave a counter that `aead_ctr_seal` has not used yet
	salt:  [AEAD_SALT_LEN]u8, // AWS-LC only
	next:  u64, // AWS-LC only: the counter of the next packet
	cur:   u64, // AWS-LC only: the counter that `aead_ctr_next` gave
}

// Sets up `a` for AES-256-GCM with `key` (32 bytes) and `salt` (4 bytes).
aead_ctr_init :: proc(a: ^Aead_Ctr, key, salt: []u8, dir: Aead_Dir) -> Error {
	a^ = {}
	if len(key) != AEAD_CTR_KEY_LEN || len(salt) != AEAD_SALT_LEN {
		return .Bad_Argument
	}
	a.dir = dir
	return lib_ctr_new(a, key, salt)
}

aead_ctr_destroy :: proc "contextless" (a: ^Aead_Ctr) {
	if a.lib != nil {
		lib_aead_free(a.lib) // also wipes the key schedule
	}
	a^ = {}
}

// The counter of the next packet. False if the library failed: the context is
// then not usable.
aead_ctr_next :: proc "contextless" (a: ^Aead_Ctr) -> (counter: u64, ok: bool) {
	if a.dir != .Seal || a.lib == nil || a.armed {
		return 0, false
	}
	counter, ok = lib_ctr_next(a)
	a.armed = ok
	return
}

// Encrypts with the counter of the last `aead_ctr_next`. Same buffers as
// `aead_seal`.
aead_ctr_seal :: proc "contextless" (a: ^Aead_Ctr, aad, plaintext, ciphertext, tag: []u8) -> bool {
	if !a.armed || len(tag) != AEAD_TAG_LEN || len(ciphertext) < len(plaintext) || len(plaintext) > 1 << 30 || len(aad) > 1 << 30 {
		return false
	}
	a.armed = false
	return lib_ctr_seal(a, aad, plaintext, ciphertext, tag)
}

// Checks the tag and decrypts the packet with counter `counter`. False if not
// authentic: then do not use `plaintext`.
aead_ctr_open :: proc "contextless" (a: ^Aead_Ctr, counter: u64, aad, ciphertext, tag, plaintext: []u8) -> bool {
	if a.dir != .Open || a.lib == nil || len(tag) != AEAD_TAG_LEN || len(plaintext) < len(ciphertext) || len(ciphertext) > 1 << 30 || len(aad) > 1 << 30 {
		return false
	}
	return lib_ctr_open(a, counter, aad, ciphertext, tag, plaintext)
}

// The `fips-indicator` of the context: 1 approved, 0 not approved, -1 not
// reported (a provider without the indicator, or AWS-LC).
aead_ctr_indicator :: proc "contextless" (a: ^Aead_Ctr) -> int {
	if a.lib == nil {
		return -1
	}
	return lib_ctr_indicator(a)
}

@(private)
be64_put :: #force_inline proc "contextless" (b: []u8, v: u64) {
	for i in 0 ..< 8 {
		b[i] = u8(v >> uint(56 - 8 * i))
	}
}

@(private)
be64_get :: #force_inline proc "contextless" (b: []u8) -> (v: u64) {
	for i in 0 ..< 8 {
		v = v << 8 | u64(b[i])
	}
	return
}
