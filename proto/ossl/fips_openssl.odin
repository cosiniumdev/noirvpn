// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// FIPS mode on OpenSSL 3: the default properties, the provider of a fetched
// cipher and the version it reports. fips.odin uses these procs.

when NOIR_CRYPTO == "openssl" {

	@(private)
	lib_fips_default_on :: proc "contextless" () -> bool {
		return EVP_default_properties_is_fips_enabled(nil) == 1
	}

	// OPENSSL_INIT_LOAD_CONFIG of openssl/crypto.h.
	@(private = "file")
	OPENSSL_INIT_LOAD_CONFIG :: 0x40

	// Loads the OpenSSL configuration, as a fetch would at its first use, and
	// asks for the default property fips=yes. The answer is final: a later fetch
	// does not change it. A configuration that cannot be loaded gives true,
	// because FIPS mode cannot be ruled out.
	@(private)
	lib_fips_config_selects :: proc "contextless" () -> bool {
		if OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, nil) != 1 {
			ERR_clear_error()
			return true
		}
		return EVP_default_properties_is_fips_enabled(nil) == 1
	}

	// Fetches AES-256-GCM with the default properties and names its provider and
	// the version of that provider. `ok` is false when the fetch fails.
	@(private)
	lib_fips_probe :: proc(name_buf, version_buf: []u8) -> (name, version: string, ok: bool) {
		c := EVP_CIPHER_fetch(nil, "AES-256-GCM", nil)
		if c == nil {
			ERR_clear_error()
			return "", "", false
		}
		defer EVP_CIPHER_free(c)
		prov := EVP_CIPHER_get0_provider(c)
		if prov == nil {
			return "", "", false
		}
		if n := OSSL_PROVIDER_get0_name(prov); n != nil {
			name = keep(name_buf, string(n))
		}
		v: cstring
		params := [2]OSSL_PARAM {
			{key = "version", data_type = OSSL_PARAM_UTF8_PTR, data = &v, return_size = OSSL_PARAM_UNMODIFIED},
			{},
		}
		if OSSL_PROVIDER_get_params(prov, &params[0]) == 1 && v != nil {
			version = keep(version_buf, string(v))
		}
		ERR_clear_error()
		return name, version, true
	}

	// "3.5.10".
	@(private)
	lib_version_short :: proc "contextless" () -> string {
		return string(OpenSSL_version(OPENSSL_VERSION_STRING))
	}
}
