// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package main

import "core:strings"
import "core:sync"
import "core:testing"
import "noir:bus"
import "noir:proto/ossl"

// The `fips` object of `status` and the `--version` line, in the mode of the
// test run (the OpenSSL configuration decides it).
@(test)
test_fips_status_texts :: proc(t: ^testing.T) {
	st := ossl.fips_start(false)
	testing.expect_value(t, st.reason, "")
	testing.expect_value(t, st.active, ossl.fips_mode())
	w: bus.Writer
	bus.writer_init(&w, context.temp_allocator)
	bus.begin_obj(&w)
	fips_write_bus(&w)
	bus.end(&w)
	text := string(bus.writer_bytes(&w))
	line := fips_version_text(st)
	if st.active {
		testing.expectf(t, strings.contains(text, `"fips":{"required":false,"active":true,"provider":"fips","module_version":"`), "%s", text)
		testing.expectf(t, strings.has_prefix(line, "FIPS mode: on (provider fips "), "%s", line)
		testing.expect(t, st.module_version != "" && st.library_version != "")
	} else {
		testing.expectf(t, strings.contains(text, `"fips":{"required":false,"active":false,"provider":"default","module_version":null,"library_version":"`), "%s", text)
		testing.expectf(t, strings.has_prefix(line, "FIPS mode: off"), "%s", line)
	}
}

// The sink of the stop line test. Other tests log through the sink while it is
// set, so it keeps only the lines of the stop.
@(private = "file")
stop_cap: struct {
	mu:    sync.Mutex,
	lines: [dynamic]string,
}

@(private = "file")
stop_sink :: proc(line: []u8) {
	if !strings.contains(string(line), "FIPS mode is required") {
		return
	}
	sync.mutex_lock(&stop_cap.mu)
	append(&stop_cap.lines, strings.clone(string(line)))
	sync.mutex_unlock(&stop_cap.mu)
}

// The line of a failed start check has one RFC 3339 stamp, then ERROR and the
// text, as every other log line of the daemon.
@(test)
test_fips_stop_line_has_one_stamp :: proc(t: ^testing.T) {
	log_set_sink(stop_sink)
	fips_stop_log("NOIRVPN_FIPS=1", "a reason")
	fips_stop_log("", "no property")
	log_set_sink(log_write)
	defer {
		for l in stop_cap.lines {
			delete(l)
		}
		delete(stop_cap.lines)
		stop_cap.lines = nil
	}
	if !testing.expect_value(t, len(stop_cap.lines), 2) {
		return
	}
	// 2026-12-13T10:20:30Z ERROR noirvpn: ...
	for line, i in stop_cap.lines {
		tail := "ERROR noirvpn: FIPS mode is required (by NOIRVPN_FIPS=1) but a reason; the program stops\n" if i == 0 else "ERROR noirvpn: FIPS mode is required (by the OpenSSL configuration (fips=yes)) but no property; the program stops\n"
		shape := strings.concatenate({"dddd-dd-ddTdd:dd:ddZ ", tail}, context.temp_allocator)
		if !testing.expectf(t, len(line) == len(shape), "line %q", line) {
			continue
		}
		for k in 0 ..< len(shape) {
			ok := line[k] == shape[k] || (shape[k] == 'd' && line[k] >= '0' && line[k] <= '9')
			testing.expectf(t, ok, "line %q", line)
		}
		testing.expect_value(t, strings.count(line, "T"), 1)
	}
}
