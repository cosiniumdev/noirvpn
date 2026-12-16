// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package config

import "core:fmt"
import "core:strings"
import "core:testing"

// `client-cert-match` and `blocked-serials` (server only): what the config keeps.

@(test)
test_client_cert_match_fields_and_types :: proc(t: ^testing.T) {
	cfg := load_server(`client-cert-match cn exact vpn-client
client-cert-match cn domain example.com
client-cert-match ou exact "Sales Dept"
client-cert-match o exact "Acme, Inc."
client-cert-match san-dns domain vpn.example.com
client-cert-match san-email exact ann@example.com
client-cert-match san-upn domain example.com
client-cert-match san-uri exact urn:vpn:staff
`)
	defer destroy(&cfg)
	if !expect_clean(t, cfg.diags) {
		return
	}
	m := cfg.server.tls.client_cert_match
	want := [?]Client_Cert_Match {
		{.Cn, .Exact, "vpn-client"},
		{.Cn, .Domain, "example.com"},
		{.Ou, .Exact, "Sales Dept"},
		{.O, .Exact, "Acme, Inc."},
		{.San_Dns, .Domain, "vpn.example.com"},
		{.San_Email, .Exact, "ann@example.com"},
		{.San_Upn, .Domain, "example.com"},
		{.San_Uri, .Exact, "urn:vpn:staff"},
	}
	if testing.expect_value(t, len(m), len(want)) {
		for w, i in want {
			testing.expect_value(t, m[i], w)
		}
	}
}

@(test)
test_client_cert_match_domain_loses_one_leading_mark :: proc(t: ^testing.T) {
	cases := [?]struct {
		line:  string,
		value: string,
	} {
		{"client-cert-match san-dns domain .example.com\n", "example.com"},
		{"client-cert-match san-email domain @example.com\n", "example.com"},
		{"client-cert-match san-dns domain example.com\n", "example.com"},
		// Only one mark goes.
		{"client-cert-match san-dns domain ..example.com\n", ".example.com"},
		// The type exact keeps the text as it is.
		{"client-cert-match san-dns exact .example.com\n", ".example.com"},
		{"client-cert-match san-email exact @example.com\n", "@example.com"},
	}
	for c in cases {
		cfg := load_server(c.line)
		if expect_clean(t, cfg.diags) && testing.expect_value(t, len(cfg.server.tls.client_cert_match), 1) {
			testing.expect_value(t, cfg.server.tls.client_cert_match[0].value, c.value)
		}
		destroy(&cfg)
	}
}

@(test)
test_client_cert_match_bad_lines :: proc(t: ^testing.T) {
	cases := [?]struct {
		line: string,
		part: string,
	} {
		{"client-cert-match xx exact a\n", "unknown field 'xx'"},
		{"client-cert-match CN exact a\n", "unknown field 'CN'"},
		{"client-cert-match cn equal a\n", "unknown type 'equal'"},
		{"client-cert-match ou domain a\n", "does not work for ou"},
		{"client-cert-match o domain a\n", "does not work for o"},
		{"client-cert-match san-uri domain a\n", "does not work for san-uri"},
		{"client-cert-match cn exact ''\n", "the value is empty"},
		{"client-cert-match cn domain .\n", "the value is empty"},
		{"client-cert-match san-email domain @\n", "the value is empty"},
		{"client-cert-match cn exact\n", "needs 3 arguments"},
		{"client-cert-match cn exact a b\n", "needs 3 arguments"},
	}
	for c in cases {
		cfg := load_server(c.line)
		expect_error(t, cfg.diags, S_FIRST_EXTRA_LINE, c.part)
		testing.expect_value(t, len(cfg.server.tls.client_cert_match), 0)
		destroy(&cfg)
	}
}

@(test)
test_client_cert_match_limits :: proc(t: ^testing.T) {
	line :: proc(n: int, value: string) -> string {
		sb := strings.builder_make(context.temp_allocator)
		for i in 0 ..< n {
			fmt.sbprintf(&sb, "client-cert-match cn exact %s%d\n", value, i)
		}
		return strings.to_string(sb)
	}
	cfg := load_server(line(CLIENT_CERT_MATCH_MAX, "n"))
	if expect_clean(t, cfg.diags) {
		testing.expect_value(t, len(cfg.server.tls.client_cert_match), CLIENT_CERT_MATCH_MAX)
	}
	destroy(&cfg)
	cfg = load_server(line(CLIENT_CERT_MATCH_MAX + 1, "n"))
	expect_error(t, cfg.diags, S_FIRST_EXTRA_LINE + CLIENT_CERT_MATCH_MAX, "at most 32 lines")
	testing.expect_value(t, len(cfg.server.tls.client_cert_match), CLIENT_CERT_MATCH_MAX)
	destroy(&cfg)

	long := strings.repeat("x", CLIENT_CERT_MATCH_VALUE_MAX, context.temp_allocator)
	cfg = load_server(fmt.tprintf("client-cert-match cn exact %s\n", long))
	if expect_clean(t, cfg.diags) {
		testing.expect_value(t, len(cfg.server.tls.client_cert_match), 1)
	}
	destroy(&cfg)
	cfg = load_server(fmt.tprintf("client-cert-match cn exact %sx\n", long))
	expect_error(t, cfg.diags, S_FIRST_EXTRA_LINE, "too long")
	destroy(&cfg)
}

@(test)
test_client_cert_match_is_for_servers :: proc(t: ^testing.T) {
	cfg := load_client("client-cert-match cn exact a\n")
	expect_error(t, cfg.diags, 0, "applies to servers only, but this is a client config")
	destroy(&cfg)
	cfg = load_client("blocked-serials /etc/noirvpn/blocked.txt\n")
	expect_error(t, cfg.diags, 0, "applies to servers only, but this is a client config")
	destroy(&cfg)
}

@(test)
test_client_cert_match_not_in_a_client_file :: proc(t: ^testing.T) {
	for line in ([]string{"client-cert-match cn exact a\n", "blocked-serials /x\n"}) {
		p := parse_text(line, "ccd")
		cfg := build_client_specific(p)
		expect_error(t, cfg.diags, 0, "cannot be used in a client config file")
		destroy(&cfg)
	}
}

@(test)
test_blocked_serials_path :: proc(t: ^testing.T) {
	cfg := load_server("blocked-serials /etc/noirvpn/blocked.txt\n")
	if expect_clean(t, cfg.diags) {
		testing.expect_value(t, cfg.server.tls.blocked_serials, "/etc/noirvpn/blocked.txt")
	}
	destroy(&cfg)
	// Not set.
	cfg = load_server("")
	testing.expect_value(t, cfg.server.tls.blocked_serials, "")
	destroy(&cfg)
}

@(test)
test_blocked_serials_bad_lines :: proc(t: ^testing.T) {
	cfg := load_server("blocked-serials a.txt\nblocked-serials b.txt\n")
	expect_error(t, cfg.diags, S_FIRST_EXTRA_LINE + 1, "is given twice")
	// The first file stays.
	testing.expect_value(t, cfg.server.tls.blocked_serials, "a.txt")
	destroy(&cfg)
	cfg = load_server("blocked-serials ''\n")
	expect_error(t, cfg.diags, S_FIRST_EXTRA_LINE, "the file name is empty")
	destroy(&cfg)
	cfg = load_server("<blocked-serials>\n0a\n</blocked-serials>\n")
	expect_error(t, cfg.diags, 0, "cannot be given as an inline <blocked-serials> block")
	destroy(&cfg)
	cfg = load_server("blocked-serials\n")
	expect_error(t, cfg.diags, S_FIRST_EXTRA_LINE, "blocked-serials")
	destroy(&cfg)
}
