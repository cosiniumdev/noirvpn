// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package server

import "core:testing"
import "noir:proto/config"
import "noir:proto/ossl"

// `min-key-level`: the leaf key of a client certificate, on the pin path and the
// chain path.

ALL_KEY_TYPES :: [?]ossl.Pub_Key_Type{.Other, .Ed25519, .P256, .Rsa, .Ec, .Mldsa44, .Mldsa65, .Mldsa87}

@(private = "file")
typed :: proc(in_: Auth_Input, kt: ossl.Pub_Key_Type) -> Auth_Input {
	in_ := in_
	in_.key.key_type = kt
	return in_
}

@(private = "file")
allowed :: proc(level: config.Min_Key_Level, kt: ossl.Pub_Key_Type) -> bool {
	#partial switch kt {
	case .Mldsa44:
		return level == .Any || level == .Mldsa44
	case .Mldsa65:
		return level != .Mldsa87
	case .Mldsa87:
		return true
	}
	return level == .Any
}

@(test)
test_key_level_ok_table :: proc(t: ^testing.T) {
	for level in config.Min_Key_Level {
		for kt in ALL_KEY_TYPES {
			testing.expect_value(t, key_level_ok(level, kt), allowed(level, kt))
		}
	}
}

@(test)
test_key_type_text :: proc(t: ^testing.T) {
	for kt in ALL_KEY_TYPES {
		testing.expect(t, len(key_type_text(kt)) > 0)
	}
	testing.expect_value(t, key_type_text(.Mldsa65), "ML-DSA-65")
}

@(test)
test_key_level_config_values :: proc(t: ^testing.T) {
	want := [?]struct {
		text:  string,
		level: config.Min_Key_Level,
	}{{"", .Any}, {"min-key-level any\n", .Any}, {"min-key-level mldsa44\n", .Mldsa44}, {"min-key-level mldsa65\n", .Mldsa65}, {"min-key-level mldsa87\n", .Mldsa87}}
	for w in want {
		cfg, ok := make_cfg(t, PINNED_BASE, w.text)
		if !ok {
			continue
		}
		testing.expect_value(t, cfg.server.min_key_level, w.level)
		testing.expect_value(t, auth_policy_from_config(&cfg.server).min_key_level, w.level)
		config.destroy(&cfg)
	}
}

@(test)
test_key_level_pin_path :: proc(t: ^testing.T) {
	for level in config.Min_Key_Level {
		extra := ""
		switch level {
		case .Any:
		case .Mldsa44:
			extra = "min-key-level mldsa44\n"
		case .Mldsa65:
			extra = "min-key-level mldsa65\n"
		case .Mldsa87:
			extra = "min-key-level mldsa87\n"
		}
		f, ok := auth_fixture(t, PINNED_BASE, extra)
		if !ok {
			return
		}
		defer auth_fixture_destroy(f)
		for kt in ALL_KEY_TYPES {
			in_ := typed(pinned_in(1, "alice"), kt)
			in_.proof = .Pin
			d := auth_decide(&f.auth, &f.pt, in_, 0)
			if allowed(level, kt) {
				testing.expectf(t, d.kind == .Accept, "pin: level %v, key %v: %v", level, kt, d.reject.reason)
			} else {
				testing.expectf(t, d.kind == .Reject && d.reject.reason == .Key_Level, "pin: level %v, key %v", level, kt)
				// The refusal names the client, and the client sees the usual text.
				testing.expect_value(t, identity_str(&d.identity), "alice")
				testing.expect_value(t, reject_client_text(d.reject), "authentication failed")
				testing.expect_value(t, d.reject.kind, Reject_Kind.Auth_Failed)
			}
		}
	}
}

@(test)
test_key_level_chain_path :: proc(t: ^testing.T) {
	f, ok := auth_fixture(t, SERVER_BASE, "min-key-level mldsa65\n")
	if !ok {
		return
	}
	defer auth_fixture_destroy(f)
	for kt in ALL_KEY_TYPES {
		d := auth_decide(&f.auth, &f.pt, typed(chain_in("laptop-17"), kt), 0)
		if allowed(.Mldsa65, kt) {
			testing.expectf(t, d.kind == .Accept, "chain: key %v: %v", kt, d.reject.reason)
		} else {
			testing.expectf(t, d.kind == .Reject && d.reject.reason == .Key_Level, "chain: key %v", kt)
		}
	}
	testing.expect_value(t, f.auth.stats.rejected[.Key_Level], u64(6))
}

@(test)
test_key_level_either_and_both_modes :: proc(t: ^testing.T) {
	for mode in ([]string{"either", "both"}) {
		text := mode == "both" ? "peer-keys peers.txt\npeer-keys-mode both\nmin-key-level mldsa87\n" : "peer-keys peers.txt\npeer-keys-mode either\nmin-key-level mldsa87\n"
		f, ok := auth_fixture(t, SERVER_BASE, text)
		if !ok {
			return
		}
		defer auth_fixture_destroy(f)
		// A pinned key (with the chain proof, as `both` needs).
		for kt in ALL_KEY_TYPES {
			in_ := typed(pinned_in(1, "alice"), kt)
			d := auth_decide(&f.auth, &f.pt, in_, 0)
			testing.expectf(t, (d.kind == .Accept) == (kt == .Mldsa87), "%s pin: key %v", mode, kt)
		}
		// A key that only the chain knows.
		if mode == "either" {
			for kt in ALL_KEY_TYPES {
				d := auth_decide(&f.auth, &f.pt, typed(chain_in("laptop-17"), kt), 0)
				testing.expectf(t, (d.kind == .Accept) == (kt == .Mldsa87), "either chain: key %v", kt)
			}
		}
	}
}

@(test)
test_key_level_any_keeps_every_key :: proc(t: ^testing.T) {
	f, ok := auth_fixture(t, SERVER_BASE, "")
	if !ok {
		return
	}
	defer auth_fixture_destroy(f)
	for kt in ALL_KEY_TYPES {
		d := auth_decide(&f.auth, &f.pt, typed(chain_in("laptop-17"), kt), 0)
		testing.expectf(t, d.kind == .Accept, "key %v", kt)
	}
	testing.expect_value(t, f.auth.stats.rejected[.Key_Level], u64(0))
}

@(test)
test_key_level_ignores_a_login_without_certificate :: proc(t: ^testing.T) {
	f, ok := auth_fixture(t, SERVER_BASE, OPT_FILE + "min-key-level mldsa87\n")
	if !ok {
		return
	}
	defer auth_fixture_destroy(f)
	d := auth_decide(&f.auth, &f.pt, nocert_in("dave", true), 0)
	testing.expect(t, d.kind != .Reject, "a password login has no certificate key")
}
