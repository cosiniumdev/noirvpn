// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "core:encoding/hex"
import "core:log"
import "core:testing"

// Decodes a hex string into temp memory. Spaces and newlines are skipped.
unhex :: proc(s: string) -> []u8 {
	clean := make([dynamic]u8, 0, len(s), context.temp_allocator)
	for c in transmute([]u8)s {
		if c != ' ' && c != '\n' && c != '\t' {
			append(&clean, c)
		}
	}
	// A full length means the decode worked, on every Odin version.
	b, _ := hex.decode(clean[:], context.temp_allocator)
	assert(len(b) * 2 == len(clean), "bad hex in test")
	return b
}

// Checks two byte slices are equal and prints both as hex if not.
expect_bytes :: proc(t: ^testing.T, got, want: []u8, what: string, loc := #caller_location) -> bool {
	ok := len(got) == len(want)
	if ok {
		for i in 0 ..< len(got) {
			if got[i] != want[i] {
				ok = false
				break
			}
		}
	}
	if !ok {
		g := hex.encode(got, context.temp_allocator)
		w := hex.encode(want, context.temp_allocator)
		testing.expectf(t, false, "%s:\n  got  %s\n  want %s", what, string(g), string(w), loc = loc)
	}
	return ok
}

// FIPS mode (a `test-fips` run): the FIPS provider has no ChaCha20-Poly1305, so
// a case with it is skipped, and the log says so.
skip_chacha_fips :: proc(cipher: Aead_Cipher, loc := #caller_location) -> bool {
	if cipher == .CHACHA20_POLY1305 && fips_mode() {
		log.warnf("skipped in FIPS mode: the FIPS provider has no ChaCha20-Poly1305 (%v)", loc)
		return true
	}
	return false
}

// FIPS mode: a TLS case that needs X25519 or X448 alone is skipped (the FIPS
// provider has neither), and the log says so.
skip_x25519_fips :: proc(what: string, loc := #caller_location) -> bool {
	if fips_mode() {
		log.warnf("skipped in FIPS mode: %s needs X25519, which the FIPS provider does not have (%v)", what, loc)
		return true
	}
	return false
}
