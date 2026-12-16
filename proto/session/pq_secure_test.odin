// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package session

import "core:testing"
import "core:time"
import "noir:proto/keys"
import "noir:proto/ossl"
import "noir:proto/push"

// `pq_secure` (`pq-level secure`) with both ends ours: the TLS settings, the epoch
// format with the SHA-384 key chain, and the fallback to the baseline format.

@(private = "file")
GROUP :: "SecP384r1MLKEM1024"

@(private = "file")
Ids :: struct {
	client, server: ossl.Identity,
	pin_c, pin_s:   [1][32]u8,
}

@(private = "file")
ids_make :: proc(t: ^testing.T, client := ossl.Identity_Kind.Mldsa87, server := ossl.Identity_Kind.Mldsa87) -> ^Ids {
	ids := new(Ids)
	err: ossl.Error
	ids.client, err = ossl.identity_generate(client, "client")
	testing.expect_value(t, err, ossl.Error.None)
	ids.server, err = ossl.identity_generate(server, "server")
	testing.expect_value(t, err, ossl.Error.None)
	ids.pin_c[0], ids.pin_s[0] = ids.client.spki_sha256, ids.server.spki_sha256
	return ids
}

@(private = "file")
ids_free :: proc(ids: ^Ids) {
	ossl.identity_destroy(&ids.client)
	ossl.identity_destroy(&ids.server)
	free(ids)
}

// Pinned identities on both ends. `secure_c` and `secure_s` turn the level on.
@(private = "file")
pair :: proc(ids: ^Ids, transport: Transport, secure_c, secure_s: bool) -> ^Duo {
	d := duo_new({mode = .Tls_Crypt, transport = transport})
	if d == nil {
		return nil
	}
	s, c := &d.scfg, &d.peers[0].cfg
	s.cert_pem, s.key_pem = transmute([]u8)ids.server.cert_pem, transmute([]u8)ids.server.key_pem
	c.cert_pem, c.key_pem = transmute([]u8)ids.client.cert_pem, transmute([]u8)ids.client.key_pem
	s.verify, c.verify = .Pinned, .Pinned
	s.pin_spki, c.pin_spki = ids.pin_c[:], ids.pin_s[:]
	s.tls_groups, c.tls_groups = GROUP, GROUP
	s.pq_secure, c.pq_secure = secure_s, secure_c
	return d
}

@(private = "file")
run :: proc(d: ^Duo) -> bool {
	if duo_start(d) != .None {
		return false
	}
	return duo_run(d, proc(d: ^Duo) -> bool {
		s := duo_srv(d)
		return d.peers[0].c.state == .Up && s != nil && s.state == .Up
	}, 30 * time.Second)
}

@(test)
pq_secure_uses_sha384_everywhere :: proc(t: ^testing.T) {
	ids := ids_make(t)
	defer ids_free(ids)
	for transport in ([]Transport{.Udp, .Tcp}) {
		d := pair(ids, transport, true, true)
		defer duo_free(d)
		// Low limits, so that the chain moves.
		d.scfg.limit_override, d.peers[0].cfg.limit_override = 40, 40
		if !testing.expect(t, run(d), "not connected") {
			return
		}
		c, s := &d.peers[0].c, duo_srv(d)
		for x in ([]^Session{c, s}) {
			testing.expect_value(t, session_data_format(x), keys.Format.Epoch)
			testing.expect_value(t, session_data_format_name(x), "epoch-sha384")
			testing.expect_value(t, push.EPOCH_FLAGS & session_protocol_flags(x), push.Protocol_Flags{.Aead_Epoch_Sha384})
			h := ossl.tls_summary(&x.ks.tls)
			testing.expect_value(t, ossl.tls_name_text(&h.cipher), PQ_SECURE_SUITE)
			testing.expect_value(t, ossl.tls_name_text(&h.group), GROUP)
		}
		testing.expect_value(t, duo_echo_many(d, 50, 100), 50)
		tx, rx := session_epochs(c)
		testing.expect(t, tx >= 3 && rx >= 3, "epochs did not move")
		testing.expect(t, session_rekey(c, d.now), "rekey")
		duo_idle(d, 5 * time.Second)
		testing.expect_value(t, c.ks.id, u8(1))
		testing.expect_value(t, session_data_format_name(c), "epoch-sha384")
		testing.expect_value(t, duo_echo_many(d, 20, 100), 20)
		testing.expect_value(t, session_counters(c).drop_data_tag, 0)
		testing.expect_value(t, session_counters(s).drop_data_tag, 0)
	}
}

// With the level on one end only, the SHA-256 chain is never used.
@(test)
pq_secure_one_end_only :: proc(t: ^testing.T) {
	ids := ids_make(t)
	defer ids_free(ids)
	Row :: struct {
		client, server: bool,
		want:           string,
	}
	for r in ([]Row{{true, false, "epoch-sha384"}, {false, true, "baseline"}, {false, false, "epoch"}}) {
		d := pair(ids, .Udp, r.client, r.server)
		defer duo_free(d)
		if !testing.expectf(t, run(d), "%v: not connected", r) {
			continue
		}
		testing.expectf(t, session_data_format_name(&d.peers[0].c) == r.want, "%v: client %s", r, session_data_format_name(&d.peers[0].c))
		testing.expectf(t, session_data_format_name(duo_srv(d)) == r.want, "%v: server %s", r, session_data_format_name(duo_srv(d)))
		if r.client || r.server {
			h := ossl.tls_summary(&d.peers[0].c.ks.tls)
			testing.expect_value(t, ossl.tls_name_text(&h.cipher), PQ_SECURE_SUITE)
		}
		duo_expect_echo(t, d)
	}
}

// An owner of the data channel without epoch keys (kernel DCO): nothing is announced.
@(test)
pq_secure_external_owner_announces_nothing :: proc(t: ^testing.T) {
	s: Session
	s.cfg.pq_secure = true
	testing.expect(t, offers_epoch_sha384(&s))
	s.cfg.ext_data = true
	testing.expect(t, !offers_epoch_sha384(&s))
	s.cfg.ext_epoch = true
	testing.expect(t, offers_epoch_sha384(&s))
	s.cfg.pq_secure = false
	testing.expect(t, !offers_epoch_sha384(&s))
}

// A peer with a weaker key, suite or TLS version does not get through the handshake.
@(test)
pq_secure_refuses_weak_peers :: proc(t: ^testing.T) {
	Row :: struct {
		name:           string,
		client, server: ossl.Identity_Kind,
		secure_c:       bool,
		secure_s:       bool,
		tls12:          bool,
	}
	rows := []Row {
		{"ML-DSA-65 client", .Mldsa65, .Mldsa87, false, true, false},
		{"Ed25519 client", .Ed25519, .Mldsa87, false, true, false},
		{"ML-DSA-65 server", .Mldsa87, .Mldsa65, true, false, false},
		{"Ed25519 server", .Mldsa87, .Ed25519, true, false, false},
		{"TLS 1.2 and P-256 server", .P256, .P256, true, false, true},
	}
	for r in rows {
		ids := ids_make(t, r.client, r.server)
		defer ids_free(ids)
		// First without the level: the same two ends connect, so the refusal below
		// comes from the level.
		for on in ([]bool{false, true}) {
			d := pair(ids, .Udp, on && r.secure_c, on && r.secure_s)
			defer duo_free(d)
			if r.tls12 {
				d.scfg.tls_max = .TLS_1_2
				// TLS 1.2 has no hybrid group.
				d.scfg.tls_groups, d.peers[0].cfg.tls_groups = "P-384:P-256", "P-384:P-256"
			}
			testing.expectf(t, run(d) == !on, "%s: level on %v", r.name, on)
		}
	}
}
