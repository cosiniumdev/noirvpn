// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// KBKDF on AWS-LC: the same bytes from one-shot HMAC (kdf.odin).

when NOIR_CRYPTO == "awslc" {

	@(private)
	lib_kbkdf_sha384 :: proc "contextless" (key, label: []u8, out: []u8) -> (ok: bool, indicator: int) {
		return kbkdf_sha384_by_hmac(key, label, out), -1
	}
}
