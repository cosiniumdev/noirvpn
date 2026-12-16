// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// The counter nonce of aead_counter.odin on AWS-LC: the counter lives in
// `Aead_Ctr` (random start from the library), and the nonce goes to the
// usual seal and open calls. The bytes on the wire are those of OpenSSL.

when NOIR_CRYPTO == "awslc" {

	@(private)
	lib_ctr_new :: proc(a: ^Aead_Ctr, key, salt: []u8) -> Error {
		copy(a.salt[:], salt)
		if a.dir == .Seal {
			start: [8]u8
			if !random_bytes(start[:]) {
				return .Lib
			}
			a.next = be64_get(start[:])
		}
		ctx, err := lib_aead_new(.AES_256_GCM, key, a.dir)
		if err != .None {
			return err
		}
		a.lib = ctx
		return .None
	}

	@(private)
	lib_ctr_next :: proc "contextless" (a: ^Aead_Ctr) -> (counter: u64, ok: bool) {
		a.cur = a.next
		a.next += 1 // wraps at 2^64
		return a.cur, true
	}

	@(private)
	lib_ctr_seal :: proc "contextless" (a: ^Aead_Ctr, aad, plaintext, ciphertext, tag: []u8) -> bool {
		nonce: [AEAD_NONCE_LEN]u8
		copy(nonce[:4], a.salt[:])
		be64_put(nonce[4:], a.cur)
		return lib_aead_seal(a.lib, nonce[:], aad, plaintext, ciphertext, tag)
	}

	@(private)
	lib_ctr_open :: proc "contextless" (a: ^Aead_Ctr, counter: u64, aad, ciphertext, tag, plaintext: []u8) -> bool {
		nonce: [AEAD_NONCE_LEN]u8
		copy(nonce[:4], a.salt[:])
		be64_put(nonce[4:], counter)
		return lib_aead_open(a.lib, nonce[:], aad, ciphertext, tag, plaintext)
	}

	@(private)
	lib_ctr_indicator :: proc "contextless" (a: ^Aead_Ctr) -> int {
		return -1
	}
}
