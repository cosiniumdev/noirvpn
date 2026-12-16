// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "core:mem"

// KBKDF in counter mode with HMAC-SHA-384 (NIST SP 800-108r1, section 4.1), the
// key chain of the FIPS data format:
//
//	block i  = HMAC-SHA-384(key, [i]_32 || label || 0x00 || [L]_32)     i = 1, 2, ...
//	output   = the first L / 8 bytes of block 1 || block 2 || ...
//
// `[n]_32` is a 32-bit big-endian number and L the output length in bits. There
// is no context field. On OpenSSL the provider does the derivation (the KDF
// named KBKDF), so in FIPS mode it runs in the validated module. AWS-LC computes
// the same bytes from HMAC.

// Longest label and output of `kbkdf_sha384`.
KBKDF_LABEL_MAX :: 64
KBKDF_OUT_MAX :: 2 * SHA384_LEN

// Fills `out` (1 to KBKDF_OUT_MAX bytes). `indicator` is the `fips-indicator` of
// the provider: 1 approved, 0 not approved, -1 not reported (no FIPS provider).
kbkdf_sha384 :: proc "contextless" (key, label: []u8, out: []u8) -> (ok: bool, indicator: int) {
	if len(key) == 0 || len(label) == 0 || len(label) > KBKDF_LABEL_MAX || len(out) == 0 || len(out) > KBKDF_OUT_MAX {
		return false, -1
	}
	return lib_kbkdf_sha384(key, label, out)
}

// The PRF input of block `i` of `kbkdf_sha384` for an output of `out_len` bytes.
// Returns its length. `buf` needs 9 + len(label) bytes.
kbkdf_prf_input :: proc "contextless" (buf: []u8, i: u32, label: []u8, out_len: int) -> int {
	put_be32(buf[0:4], i)
	n := 4 + copy(buf[4:], label)
	buf[n] = 0
	put_be32(buf[n + 1:][:4], u32(out_len * 8))
	return n + 5
}

// The KBKDF of `kbkdf_sha384` built from one-shot HMAC. The AWS-LC backend uses
// it; tests use it as the independent calculation.
kbkdf_sha384_by_hmac :: proc "contextless" (key, label: []u8, out: []u8) -> bool {
	if len(label) > KBKDF_LABEL_MAX || len(out) > KBKDF_OUT_MAX {
		return false
	}
	input: [9 + KBKDF_LABEL_MAX]u8
	block: [SHA384_LEN]u8
	defer mem.zero_explicit(&block, size_of(block))
	done := 0
	for i: u32 = 1; done < len(out); i += 1 {
		n := kbkdf_prf_input(input[:], i, label, len(out))
		if !hmac(.SHA384, key, input[:n], block[:]) {
			return false
		}
		done += copy(out[done:], block[:])
	}
	return true
}

@(private)
put_be32 :: #force_inline proc "contextless" (b: []u8, v: u32) {
	b[0] = u8(v >> 24)
	b[1] = u8(v >> 16)
	b[2] = u8(v >> 8)
	b[3] = u8(v)
}
