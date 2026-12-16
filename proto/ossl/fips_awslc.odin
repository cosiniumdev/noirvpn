// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// AWS-LC has no OpenSSL providers, so a build on it never runs in FIPS mode.

when NOIR_CRYPTO == "awslc" {

	@(private)
	lib_fips_default_on :: proc "contextless" () -> bool {
		return false
	}

	@(private)
	lib_fips_config_selects :: proc "contextless" () -> bool {
		return false
	}

	@(private)
	lib_fips_probe :: proc(name_buf, version_buf: []u8) -> (name, version: string, ok: bool) {
		return "", "", false
	}

	@(private)
	lib_version_short :: proc "contextless" () -> string {
		return string(OpenSSL_version(OPENSSL_VERSION))
	}
}
