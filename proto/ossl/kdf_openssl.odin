// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// KBKDF on OpenSSL 3: the KDF of the provider (EVP_KDF "KBKDF").

when NOIR_CRYPTO == "openssl" {

	@(private)
	lib_kbkdf_sha384 :: proc "contextless" (key, label: []u8, out: []u8) -> (ok: bool, indicator: int) {
		kdf := EVP_KDF_fetch(nil, "KBKDF", nil)
		if kdf == nil {
			ERR_clear_error()
			return false, -1
		}
		defer EVP_KDF_free(kdf)
		ctx := EVP_KDF_CTX_new(kdf)
		if ctx == nil {
			ERR_clear_error()
			return false, -1
		}
		defer EVP_KDF_CTX_free(ctx)
		mode := cstring("COUNTER")
		mac := cstring("HMAC")
		digest := cstring("SHA2-384")
		use_l, use_sep, r: cint = 1, 1, 32
		params := [9]OSSL_PARAM {
			utf8_param("mode", mode),
			utf8_param("mac", mac),
			utf8_param("digest", digest),
			{key = "key", data_type = OSSL_PARAM_OCTET_STRING, data = raw_data(key), data_size = csize(len(key)), return_size = OSSL_PARAM_UNMODIFIED},
			{key = "salt", data_type = OSSL_PARAM_OCTET_STRING, data = raw_data(label), data_size = csize(len(label)), return_size = OSSL_PARAM_UNMODIFIED},
			int_param("use-l", &use_l),
			int_param("use-separator", &use_sep),
			int_param("r", &r),
			{},
		}
		if EVP_KDF_derive(ctx, raw_data(out), csize(len(out)), &params[0]) != 1 {
			ERR_clear_error()
			return false, -1
		}
		ind: cint = -1
		get := [2]OSSL_PARAM{int_param("fips-indicator", &ind), {}}
		if EVP_KDF_CTX_get_params(ctx, &get[0]) != 1 {
			ind = -1
		}
		ERR_clear_error()
		return true, int(ind)
	}

	@(private)
	utf8_param :: #force_inline proc "contextless" (key: cstring, value: cstring) -> OSSL_PARAM {
		return {key = key, data_type = OSSL_PARAM_UTF8_STRING, data = rawptr(value), data_size = csize(len(value)), return_size = OSSL_PARAM_UNMODIFIED}
	}

	@(private)
	int_param :: #force_inline proc "contextless" (key: cstring, value: ^cint) -> OSSL_PARAM {
		return {key = key, data_type = OSSL_PARAM_INTEGER, data = value, data_size = size_of(cint), return_size = OSSL_PARAM_UNMODIFIED}
	}
}
