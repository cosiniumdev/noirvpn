// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// A program without a dynamic loader (fully static, musl) cannot load the
// FIPS provider module (fips.so).
when ODIN_OS == .Linux {
	foreign import fips_libc "system:c"

	@(private = "file")
	@(default_calling_convention = "c")
	foreign fips_libc {
		// The C type is unsigned long: one machine word on Linux.
		getauxval :: proc(t: uint) -> uint ---
	}

	@(private = "file")
	AT_BASE :: 7

	@(private)
	lib_is_static :: proc "contextless" () -> bool {
		return getauxval(AT_BASE) == 0
	}
} else {
	@(private)
	lib_is_static :: proc "contextless" () -> bool {
		return false
	}
}
