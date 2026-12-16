// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package session

import "core:log"
import "core:strings"
import "core:testing"
import "core:time"
import "noir:proto/keys"
import "noir:proto/ossl"
import "noir:proto/push"

// The FIPS data format (`fips_format`, `aead-epoch-fips`) end to end: both
// ends with it, and the refusals when only one end has it.

@(private = "file")
AES256_ONLY := [1]push.Cipher{.Aes_256_Gcm}

// Server flags of a noirvpn server without the FIPS format (or a stock one).
@(private = "file")
NO_FIPS_FLAGS :: push.Protocol_Flags{.Cc_Exit, .Dyn_Tls_Crypt, .Aead_Epoch, .Aead_Epoch_Sha384}

@(private = "file")
fips_duo :: proc(transport: Transport, client, server: bool) -> ^Duo {
	d := duo_new({mode = .Tls_Crypt, transport = transport, cipher = .Aes_256_Gcm})
	if d == nil {
		return nil
	}
	// As in FIPS mode: the format and the TLS 1.3 AES-256 suite.
	d.scfg.fips_format, d.scfg.fips_tls = server, server
	if server {
		d.scfg.ciphers = AES256_ONLY[:]
	}
	d.peers[0].cfg.fips_format, d.peers[0].cfg.fips_tls = client, client
	return d
}

@(private = "file")
up :: proc(d: ^Duo) -> bool {
	if duo_start(d) != .None {
		return false
	}
	return duo_run(d, proc(d: ^Duo) -> bool {
		s := duo_srv(d)
		return d.peers[0].c.state == .Up && s != nil && s.state == .Up
	}, 30 * time.Second)
}

@(test)
fips_format_both_ends :: proc(t: ^testing.T) {
	for transport in ([]Transport{.Udp, .Tcp}) {
		d := fips_duo(transport, true, true)
		if d == nil {
			return
		}
		defer duo_free(d)
		// Low usage limits, so that the epochs move.
		d.scfg.limit_override, d.peers[0].cfg.limit_override = 40, 40
		if !testing.expectf(t, up(d), "%v: not connected", transport) {
			duo_dump(d)
			return
		}
		c, s := &d.peers[0].c, duo_srv(d)
		for x in ([]^Session{c, s}) {
			testing.expect_value(t, session_data_format(x), keys.Format.Fips)
			testing.expect_value(t, session_data_format_name(x), "epoch-fips")
			testing.expect_value(t, push.EPOCH_FLAGS & session_protocol_flags(x), push.Protocol_Flags{.Aead_Epoch_Fips})
			h := ossl.tls_summary(&x.ks.tls)
			testing.expect_value(t, ossl.tls_name_text(&h.cipher), PQ_SECURE_SUITE)
		}
		testing.expect_value(t, duo_echo_many(d, 50, 100), 50)
		tx, rx := session_epochs(c)
		testing.expectf(t, tx >= 3 && rx >= 3, "epochs did not move: %d %d", tx, rx)
		testing.expect(t, session_rekey(c, d.now), "rekey")
		duo_idle(d, 5 * time.Second)
		testing.expect_value(t, c.ks.id, u8(1))
		testing.expect_value(t, session_data_format_name(c), "epoch-fips")
		testing.expect_value(t, duo_echo_many(d, 20, 100), 20)
		testing.expect_value(t, session_counters(c).drop_data_tag, 0)
		testing.expect_value(t, session_counters(s).drop_data_tag, 0)
	}
}

// A server that is not in FIPS mode knows the format and uses it for a client
// that announces it.
@(test)
fips_format_client_only :: proc(t: ^testing.T) {
	d := fips_duo(.Udp, true, false)
	if d == nil {
		return
	}
	defer duo_free(d)
	if !testing.expect(t, up(d), "not connected") {
		return
	}
	testing.expect_value(t, session_data_format_name(&d.peers[0].c), "epoch-fips")
	testing.expect_value(t, session_data_format_name(duo_srv(d)), "epoch-fips")
	duo_expect_echo(t, d)
}

// A server in FIPS mode refuses a client without the format; the client
// gets the reason in AUTH_FAILED (a stock client too: it sends no
// IV_NOIR_EPOCH line).
@(test)
fips_server_refuses_other_clients :: proc(t: ^testing.T) {
	d := fips_duo(.Udp, false, true)
	if d == nil {
		return
	}
	defer duo_free(d)
	testing.expect_value(t, duo_start(d), Error.None)
	testing.expect(t, duo_run(d, duo_both_done, 30 * time.Second), "no end")
	c := &d.peers[0]
	cev, ok := duo_last(c.ev[:], c.ev_n, .Auth_Failed)
	testing.expect(t, ok, "no Auth_Failed on the client")
	testing.expect_value(t, event_text(&cev), push.NCP_FAIL_MISSING_FIPS_FORMAT)
	testing.expect_value(t, session_fail_reason(&c.c), Fail_Reason.Auth_Failed)
}

// A client in FIPS mode ends the connection when the server does not push the
// format (a server without it, or a stock server).
@(test)
fips_client_ends_without_the_format :: proc(t: ^testing.T) {
	d := fips_duo(.Udp, true, false)
	if d == nil {
		return
	}
	defer duo_free(d)
	d.scfg.flags = NO_FIPS_FLAGS
	testing.expect_value(t, duo_start(d), Error.None)
	_ = duo_run(d, proc(d: ^Duo) -> bool {return d.peers[0].c.state == .Failed}, 30 * time.Second)
	c := &d.peers[0]
	testing.expect_value(t, c.c.state, State.Failed)
	testing.expect_value(t, session_fail_reason(&c.c), Fail_Reason.Push)
	ev, ok := duo_last(c.ev[:], c.ev_n, .Failed)
	testing.expect(t, ok, "no Failed event")
	testing.expectf(t, strings.has_prefix(event_text(&ev), "FIPS mode: the server did not select"), "text %q", event_text(&ev))
}

// The FIPS format has AES-256-GCM only, and no external data channel.
@(test)
fips_format_config_rules :: proc(t: ^testing.T) {
	both := [2]push.Cipher{.Aes_256_Gcm, .Aes_128_Gcm}
	d := fips_duo(.Udp, true, false)
	if d == nil {
		return
	}
	defer duo_free(d)
	d.peers[0].cfg.ciphers = both[:]
	testing.expect_value(t, duo_start(d), Error.Bad_Config)
}

// FIPS mode (a `test-fips` run): a case with ChaCha20-Poly1305 is skipped, and the
// log says so.
skip_cipher :: proc(c: push.Cipher, loc := #caller_location) -> bool {
	if c == .Chacha20_Poly1305 && ossl.fips_mode() {
		log.warnf("skipped in FIPS mode: the FIPS provider has no ChaCha20-Poly1305 (%v)", loc)
		return true
	}
	return false
}
