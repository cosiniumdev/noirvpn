// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// The counter nonce of aead_counter.odin on OpenSSL 3: the GCM controls that set
// the fixed field (EVP_CTRL_GCM_SET_IV_FIXED), let the context generate the
// next counter (EVP_CTRL_GCM_IV_GEN) and set the counter of a received packet
// (EVP_CTRL_GCM_SET_IV_INV). The default provider has them too.

when NOIR_CRYPTO == "openssl" {

	@(private)
	lib_ctr_new :: proc(a: ^Aead_Ctr, key, salt: []u8) -> Error {
		evp := EVP_CIPHER_fetch(nil, "AES-256-GCM", nil)
		if evp == nil {
			ERR_clear_error()
			return .Lib
		}
		defer EVP_CIPHER_free(evp)
		ctx := EVP_CIPHER_CTX_new()
		if ctx == nil {
			return .Alloc
		}
		ok: bool
		switch a.dir {
		case .Seal:
			ok = EVP_EncryptInit_ex(ctx, evp, nil, raw_data(key), nil) == 1
		case .Open:
			ok = EVP_DecryptInit_ex(ctx, evp, nil, raw_data(key), nil) == 1
		}
		ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, AEAD_NONCE_LEN, nil) == 1
		// A seal context picks a random start for the counter here.
		ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, AEAD_SALT_LEN, raw_data(salt)) == 1
		if !ok {
			ERR_clear_error()
			EVP_CIPHER_CTX_free(ctx)
			return .Lib
		}
		a.lib = ctx
		return .None
	}

	@(private)
	lib_ctr_next :: proc "contextless" (a: ^Aead_Ctr) -> (counter: u64, ok: bool) {
		c: [AEAD_COUNTER_LEN]u8
		if EVP_CIPHER_CTX_ctrl(a.lib, EVP_CTRL_GCM_IV_GEN, AEAD_COUNTER_LEN, &c[0]) != 1 {
			ERR_clear_error()
			return 0, false
		}
		return be64_get(c[:]), true
	}

	@(private)
	lib_ctr_seal :: proc "contextless" (a: ^Aead_Ctr, aad, plaintext, ciphertext, tag: []u8) -> bool {
		ctx := a.lib
		n: cint
		ok := true
		if len(aad) > 0 {
			ok = EVP_EncryptUpdate(ctx, nil, &n, raw_data(aad), cint(len(aad))) == 1
		}
		if ok && len(plaintext) > 0 {
			ok = EVP_EncryptUpdate(ctx, raw_data(ciphertext), &n, raw_data(plaintext), cint(len(plaintext))) == 1
		}
		scratch: [16]u8
		ok = ok && EVP_EncryptFinal_ex(ctx, &scratch[0], &n) == 1
		ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, AEAD_TAG_LEN, raw_data(tag)) == 1
		if !ok {
			ERR_clear_error()
		}
		return ok
	}

	@(private)
	lib_ctr_open :: proc "contextless" (a: ^Aead_Ctr, counter: u64, aad, ciphertext, tag, plaintext: []u8) -> bool {
		ctx := a.lib
		c: [AEAD_COUNTER_LEN]u8
		be64_put(c[:], counter)
		n: cint
		ok := EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_INV, AEAD_COUNTER_LEN, &c[0]) == 1
		if ok && len(aad) > 0 {
			ok = EVP_DecryptUpdate(ctx, nil, &n, raw_data(aad), cint(len(aad))) == 1
		}
		if ok && len(ciphertext) > 0 {
			ok = EVP_DecryptUpdate(ctx, raw_data(plaintext), &n, raw_data(ciphertext), cint(len(ciphertext))) == 1
		}
		ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, AEAD_TAG_LEN, raw_data(tag)) == 1
		scratch: [16]u8
		ok = ok && EVP_DecryptFinal_ex(ctx, &scratch[0], &n) == 1
		if !ok {
			ERR_clear_error() // a bad tag leaves an entry in the error queue
		}
		return ok
	}

	@(private)
	lib_ctr_indicator :: proc "contextless" (a: ^Aead_Ctr) -> int {
		ind: cint = -1
		params := [2]OSSL_PARAM{int_param("fips-indicator", &ind), {}}
		if EVP_CIPHER_CTX_get_params(a.lib, &params[0]) != 1 {
			ERR_clear_error()
			return -1
		}
		return int(ind)
	}
}
