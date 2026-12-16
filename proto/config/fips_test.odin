// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package config

import "core:strings"
import "core:testing"

// Builds with `Parsed.fips` set, as a daemon in FIPS mode does.
@(private = "file")
load_fips :: proc(base, extra: string) -> Config {
	p := parse_text(strings.concatenate({base, extra}, context.temp_allocator), "test.conf")
	p.fips = true
	return build(p)
}

@(test)
test_fips_client_defaults :: proc(t: ^testing.T) {
	for extra in ([]string{"", "data-ciphers ?CHACHA20-POLY1305:AES-256-GCM:?AES-128-GCM\n", "data-ciphers DEFAULT\n", "data-format fips\n", "pq-mode prefer\n", "tls-version-min 1.2\n", "tls-groups X25519MLKEM768:X25519\n"}) {
		cfg := load_fips(CLIENT_BASE, extra)
		if !testing.expectf(t, !diags_have_error(cfg.diags), "%q: %s", extra, diag_text(cfg.diags)) {
			destroy(&cfg)
			continue
		}
		c := &cfg.client
		testing.expect(t, c.fips)
		testing.expect_value(t, c.data_format, Data_Format.Fips)
		testing.expect_value(t, c.tls.pq_level, Pq_Level.Default)
		testing.expect_value(t, c.tls.pq_mode, Pq_Mode.Require)
		testing.expect_value(t, c.tls.version_min, Tls_Version.V1_3)
		testing.expect(t, len(c.data_ciphers) == 1 && c.data_ciphers[0] == .Aes_256_Gcm)
		testing.expect_value(t, c.datapath, Datapath.Userspace)
		destroy(&cfg)
	}
	// `pq-level secure` keeps all of its rules.
	cfg := load_fips(CLIENT_BASE, "pq-level secure\n")
	testing.expect_value(t, cfg.client.tls.pq_level, Pq_Level.Secure)
	testing.expect_value(t, cfg.client.tls.tls_groups, "SecP384r1MLKEM1024")
	destroy(&cfg)
}

@(test)
test_fips_refusals :: proc(t: ^testing.T) {
	Row :: struct {
		extra, text: string,
	}
	for r in ([]Row {
			{"data-ciphers CHACHA20-POLY1305:AES-256-GCM\n", "FIPS mode allows only the data cipher AES-256-GCM, but data-ciphers lists CHACHA20-POLY1305"},
			{"data-ciphers AES-256-GCM:AES-128-GCM\n", "data-ciphers lists AES-128-GCM"},
			{"ncp-ciphers AES-128-GCM\n", "data-ciphers lists AES-128-GCM"},
			{"tls-version-max 1.2\n", "FIPS mode needs TLS 1.3"},
			{"tls-groups X25519:P-384\n", "FIPS mode needs the group SecP384r1MLKEM1024, SecP256r1MLKEM768 or X25519MLKEM768"},
			{"tls-groups X448MLKEM1024\n", "FIPS mode needs the group SecP384r1MLKEM1024, SecP256r1MLKEM768 or X25519MLKEM768"},
			{"pq-mode off\n", "FIPS mode needs the post-quantum key exchange"},
		}) {
		cfg := load_fips(CLIENT_BASE, r.extra)
		testing.expectf(t, diags_have_error(cfg.diags) && strings.contains(diag_text(cfg.diags), r.text), "%q: %s", r.extra, diag_text(cfg.diags))
		destroy(&cfg)
	}
}

@(test)
test_fips_datapath_warning :: proc(t: ^testing.T) {
	for dp in ([]string{"dco", "udco", "auto"}) {
		cfg := load_fips(CLIENT_BASE, strings.concatenate({"datapath ", dp, "\n"}, context.temp_allocator))
		expect_warning(t, cfg.diags, FIRST_EXTRA_LINE, "the kernel module and the DCO service do not have the FIPS data format")
		testing.expect_value(t, cfg.client.datapath, Datapath.Userspace)
		destroy(&cfg)
	}
	cfg := load_fips(CLIENT_BASE, "data-format auto\n")
	expect_warning(t, cfg.diags, FIRST_EXTRA_LINE, "FIPS mode always uses data-format fips")
	testing.expect_value(t, cfg.client.data_format, Data_Format.Fips)
	destroy(&cfg)
}

@(test)
test_fips_server :: proc(t: ^testing.T) {
	cfg := load_fips(SERVER_BASE, "")
	if expect_clean(t, cfg.diags) {
		s := &cfg.server
		testing.expect(t, s.fips)
		testing.expect_value(t, s.data_format, Data_Format.Fips)
		testing.expect_value(t, s.min_key_level, Min_Key_Level.Any)
		testing.expect_value(t, s.tls.pq_mode, Pq_Mode.Require)
		testing.expect(t, len(s.data_ciphers) == 1 && s.data_ciphers[0] == .Aes_256_Gcm)
	}
	destroy(&cfg)
	cfg = load_fips(SERVER_BASE, "data-ciphers CHACHA20-POLY1305\n")
	testing.expect(t, diags_have_error(cfg.diags))
	destroy(&cfg)
}

// `data-format fips` without FIPS mode: only the data format changes.
@(test)
test_data_format_option :: proc(t: ^testing.T) {
	cfg := load_client("data-format fips\ndata-ciphers CHACHA20-POLY1305:AES-256-GCM\ndatapath udco\n")
	testing.expectf(t, !diags_have_error(cfg.diags), "%s", diag_text(cfg.diags))
	expect_warning(t, cfg.diags, FIRST_EXTRA_LINE + 2, "data-format fips runs the data channel in this process")
	c := &cfg.client
	testing.expect(t, !c.fips)
	testing.expect_value(t, c.data_format, Data_Format.Fips)
	testing.expect_value(t, c.tls.pq_level, Pq_Level.Default)
	testing.expect(t, len(c.data_ciphers) == 1 && c.data_ciphers[0] == .Aes_256_Gcm)
	testing.expect_value(t, c.datapath, Datapath.Userspace)
	destroy(&cfg)
	cfg = load_client("data-format fips\ndata-ciphers AES-128-GCM\n")
	expect_error(t, cfg.diags, FIRST_EXTRA_LINE + 1, "data-format fips needs the cipher AES-256-GCM")
	destroy(&cfg)
	cfg = load_client("data-format other\n")
	expect_error(t, cfg.diags, FIRST_EXTRA_LINE, "must be auto or fips")
	destroy(&cfg)
	cfg = load_client("")
	testing.expect_value(t, cfg.client.data_format, Data_Format.Auto)
	destroy(&cfg)
}
