// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "base:intrinsics"
import "core:fmt"
import "core:os"

// FIPS mode: the crypto of the program runs in the validated OpenSSL FIPS
// provider, and the program refuses what that provider does not approve.
//
//	fips_required()        does something outside the configuration ask for the mode?
//	fips_start(required)   once at start, before any key: decides the mode and checks it
//	fips_mode()            any time, any thread: is the mode on?
//	fips_status()          the record for logs, `--version` and the control bus
//
// The mode is on when it is required, or when the library already runs with
// the default property `fips=yes` (a FIPS configuration of the system). In the
// mode these checks must pass, else the program stops:
//
//	1. the default properties of the library have `fips=yes`
//	2. AES-256-GCM comes from the provider named `fips`
//	3. that provider reports its version
//
// There is no fallback to another provider. A test binary that never calls
// `fips_start` gets the mode from the library configuration alone. A failed
// check stops the program with FIPS_EXIT.

// The environment variable that requires FIPS mode when it is "1".
FIPS_ENV :: "NOIRVPN_FIPS"

// The name of the provider that FIPS mode needs.
FIPS_PROVIDER :: "fips"

// The exit code of a failed start check (EX_CONFIG of sysexits.h).
FIPS_EXIT :: 78

// What `fips_start` found. The strings stay valid for the life of the program.
Fips_Status :: struct {
	// Something outside the configuration asks for FIPS mode (see `fips_required`).
	required:        bool,
	// FIPS mode is on and its checks passed.
	active:          bool,
	// The provider of AES-256-GCM: "fips", "default", or "" if the fetch failed.
	provider:        string,
	// The version of the provider "fips" ("" when another provider serves).
	module_version:  string,
	// The version of the crypto library, such as "3.5.10".
	library_version: string,
	// What required the mode, for the log ("" if nothing did).
	source:          string,
	// Why the checks failed. Empty when they passed, or when the mode is off.
	reason:          string,
}

// A build may set this in `@(init)` to add a source that requires FIPS mode,
// for example a state file of the system. It returns true and a short name of
// the source for the log.
fips_requirement_hook: proc() -> (required: bool, source: string)

// 0: not known yet, 1: off, 2: on.
@(private)
fips_known: i32
@(private)
fips_state: Fips_Status
@(private)
fips_text: struct {
	provider: [64]u8,
	version:  [64]u8,
	library:  [64]u8,
	reason:   [256]u8,
	source:   [128]u8,
}

// Does the environment or the build hook ask for FIPS mode? `source` names
// the reason for the log.
fips_required :: proc() -> (required: bool, source: string) {
	// On some systems the lookup also writes the name to the buffer.
	buf: [64]u8
	if os.get_env_buf(buf[:], FIPS_ENV) == "1" {
		return true, FIPS_ENV + "=1"
	}
	if fips_requirement_hook != nil {
		if r, s := fips_requirement_hook(); r {
			return true, s
		}
	}
	return false, ""
}

// Does the OpenSSL configuration select FIPS mode, with the default property
// fips=yes? The configuration is loaded first, so the answer is final. A build
// without providers says false. A program that reads a state file of the
// system asks this when the file is missing.
fips_property :: proc "contextless" () -> bool {
	return lib_fips_config_selects()
}

// Decides FIPS mode and runs its checks. Call it once at start, before any key
// or TLS context exists. A status with `reason` set means: stop the program.
fips_start :: proc(required: bool, source := "") -> Fips_Status {
	st := Fips_Status {
		required        = required,
		library_version = keep(fips_text.library[:], lib_version_short()),
		source          = keep(fips_text.source[:], source),
	}
	props := lib_fips_default_on()
	prov, ver, ok := lib_fips_probe(fips_text.provider[:], fips_text.version[:])
	st.provider = prov
	if prov == FIPS_PROVIDER {
		st.module_version = ver
	}
	if !required && !props {
		fips_state = st
		intrinsics.atomic_store_explicit(&fips_known, 1, .Release)
		return st
	}
	switch {
	case NOIR_CRYPTO != "openssl":
		st.reason = "this build uses AWS-LC, which cannot load the OpenSSL FIPS provider"
	case lib_is_static():
		st.reason = "this program links OpenSSL statically and cannot load the FIPS provider module (fips.so); use the shared build (OPENSSL_LINK=shared)"
	case !props:
		st.reason = "the crypto library does not have the default property fips=yes, so the OpenSSL configuration does not select the FIPS provider"
	case !ok:
		st.reason = "the crypto library has no AES-256-GCM: the FIPS provider did not load or failed its self-test"
	case prov != FIPS_PROVIDER:
		st.reason = fmt.bprintf(fips_text.reason[:], "AES-256-GCM comes from the provider '%s', and FIPS mode needs '%s'", prov, FIPS_PROVIDER)
	case st.module_version == "":
		st.reason = "the FIPS provider does not report its version"
	}
	st.active = st.reason == ""
	fips_state = st
	intrinsics.atomic_store_explicit(&fips_known, 2, .Release)
	return st
}

// Is FIPS mode on? Before `fips_start` the answer comes from the library
// configuration (the default property `fips=yes`).
fips_mode :: proc "contextless" () -> bool {
	k := intrinsics.atomic_load_explicit(&fips_known, .Acquire)
	if k == 0 {
		k = 2 if lib_fips_default_on() else 1
		intrinsics.atomic_store_explicit(&fips_known, k, .Release)
	}
	return k == 2
}

// The record of `fips_start`. Before it ran: only `active`, from the library
// configuration, and the library version.
fips_status :: proc() -> Fips_Status {
	if intrinsics.atomic_load_explicit(&fips_known, .Acquire) != 0 && fips_state.library_version != "" {
		return fips_state
	}
	return Fips_Status{active = fips_mode(), library_version = lib_version_short()}
}

// Copies `s` into `buf` (cut to its size) and returns the copy.
@(private)
keep :: proc(buf: []u8, s: string) -> string {
	n := copy(buf, s)
	return string(buf[:n])
}
