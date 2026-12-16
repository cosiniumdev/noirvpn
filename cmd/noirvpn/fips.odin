// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package main

import "core:fmt"
import "noir:bus"
import "noir:proto/ossl"

// FIPS mode (docs/fips.md):
//
//	run, --check-config, --version
//	  -> fips_begin            decides the mode and checks the provider
//	       reason set          stop: exit 78 (Exit.Fips), no fallback
//	  -> config.build          Parsed.fips: the rules of FIPS mode
//	  -> aead_start -> fips_log
//	status, --version          fips_write_bus, fips_version_text

// Decides FIPS mode before the config is read. False: the mode is required
// and its checks failed; the message is on stderr, and the caller exits with
// Exit.Fips.
fips_begin :: proc() -> (ossl.Fips_Status, bool) {
	req, source := ossl.fips_required()
	st := ossl.fips_start(req, source)
	if st.reason != "" {
		fips_stop_log(source, st.reason)
		return st, false
	}
	return st, true
}

// The line of a failed start check, on the log sink (stderr): one stamp, then
// the text. The control program shows this line as the cause of the stop.
fips_stop_log :: proc(source, reason: string) {
	by := source if source != "" else "the OpenSSL configuration (fips=yes)"
	logf(.Error, "noirvpn: FIPS mode is required (by %s) but %s; the program stops", by, reason)
}

// The start log line of FIPS mode.
fips_log :: proc() {
	st := ossl.fips_status()
	if !st.active {
		logf(.Debug, "FIPS mode: off (crypto library %s)", st.library_version)
		return
	}
	logf(
		.Notice,
		"FIPS mode: on; it uses the validated OpenSSL FIPS provider (%s %s, crypto library %s%s)",
		st.provider, st.module_version, st.library_version, fips_source_text(st),
	) // fmt: skip
}

// The `--version` line.
fips_version_text :: proc(st: ossl.Fips_Status) -> string {
	if !st.active {
		return fmt.tprintf("FIPS mode: off (crypto library %s)", st.library_version)
	}
	return fmt.tprintf("FIPS mode: on (provider %s %s, crypto library %s%s)", st.provider, st.module_version, st.library_version, fips_source_text(st))
}

// Writes the `fips` object of `status`.
fips_write_bus :: proc(w: ^bus.Writer) {
	st := ossl.fips_status()
	bus.kv_obj(w, "fips")
	bus.kv_bool(w, "required", st.required)
	bus.kv_bool(w, "active", st.active)
	bus.kv_str_or_null(w, "provider", st.provider, st.provider != "")
	bus.kv_str_or_null(w, "module_version", st.module_version, st.module_version != "")
	bus.kv_str(w, "library_version", st.library_version)
	bus.end(w)
}

@(private = "file")
fips_source_text :: proc(st: ossl.Fips_Status) -> string {
	if st.source == "" {
		return ", from the OpenSSL configuration"
	}
	return fmt.tprintf(", required by %s", st.source)
}
