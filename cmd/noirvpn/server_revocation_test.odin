// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

#+build linux
package main

import "core:fmt"
import "core:os"
import "core:testing"
import "noir:engine"
import "noir:proto/ossl"

// `peer.kick` and `daemon.reload` load the revocation lists at once
// (`srv_revocation_poll`), so a client that comes back right after a change of
// `blocked-serials` meets the new list. The certificates are the block list PKI
// of proto/ossl: a root, a server (serial 0A1C), and clients 0A1B and C0FFEE12.

@(private = "file")
BLK_ROOT := #load("../../proto/ossl/testdata/blk_root.crt.pem")
@(private = "file")
BLK_SERVER_CRT := #load("../../proto/ossl/testdata/blk_two.crt.pem")
@(private = "file")
BLK_SERVER_KEY := #load("../../proto/ossl/testdata/blk_two.key.pem")
@(private = "file")
BLK_CLIENT_CRT := #load("../../proto/ossl/testdata/blk_client.crt.pem")
@(private = "file")
BLK_CLIENT_KEY := #load("../../proto/ossl/testdata/blk_client.key.pem")
@(private = "file")
BLK_HI_CRT := #load("../../proto/ossl/testdata/blk_hi.crt.pem")
@(private = "file")
BLK_HI_KEY := #load("../../proto/ossl/testdata/blk_hi.key.pem")

@(private = "file")
free_strings :: proc(l: ^[dynamic]string) {
	for s in l {
		delete(s)
	}
	delete(l^)
}

// One TLS handshake of a client against the server context, as the session
// layer does it: the `tls_prepare` hook first, then a new TLS session.
@(private = "file")
handshake :: proc(t: ^testing.T, ctx: ^ossl.Tls_Ctx, prep: ^Tls_Prep, crt, key: []u8) -> (ok: bool, blocked: bool) {
	ccfg := ossl.Tls_Config {
		role        = .Client,
		cert_pem    = crt,
		key_pem     = key,
		min_version = .TLS_1_3,
		verify      = .Chain,
		ca_pem      = BLK_ROOT,
	}
	cctx, cerr := ossl.tls_ctx_create(ccfg)
	if !testing.expect_value(t, cerr, ossl.Error.None) {
		return false, false
	}
	defer ossl.tls_ctx_destroy(&cctx)
	engine.tls_prepare_server(prep, ctx)
	c, e1 := ossl.tls_session_create(&cctx)
	s, e2 := ossl.tls_session_create(ctx)
	defer ossl.tls_session_destroy(&c)
	defer ossl.tls_session_destroy(&s)
	if !testing.expect_value(t, e1, ossl.Error.None) || !testing.expect_value(t, e2, ossl.Error.None) {
		return false, false
	}
	_, ss := ossl.tls_loopback(&c, &s)
	return ss == .Done, ossl.tls_cert_blocked(&s)
}

@(test)
test_kick_loads_the_block_list_before_the_next_handshake :: proc(t: ^testing.T) {
	path := fmt.aprintf("/tmp/noirvpn-test-kick-%d.txt", os.get_pid())
	defer delete(path)
	defer os.remove(path)
	_ = os.write_entire_file(path, transmute([]u8)string("0b02\n"))

	errors: [dynamic]string
	defer free_strings(&errors)
	d: Srv
	defer blocked_destroy(&d.set.blocked)
	if !testing.expect(t, blocked_init(&d.set.blocked, path, &errors)) {
		return
	}
	scfg := ossl.Tls_Config {
		role             = .Server,
		cert_pem         = BLK_SERVER_CRT,
		key_pem          = BLK_SERVER_KEY,
		min_version      = .TLS_1_3,
		verify           = .Chain,
		ca_pem           = BLK_ROOT,
		block_list       = true,
		blocked          = d.set.blocked.keys,
		blocked_revision = d.set.blocked.revision,
	}
	ctx, err := ossl.tls_ctx_create(scfg)
	if !testing.expect_value(t, err, ossl.Error.None) {
		return
	}
	defer ossl.tls_ctx_destroy(&ctx)
	prep := Tls_Prep {
		blocked = &d.set.blocked,
	}

	// The client of serial 0A1B comes in: it is not on the list. This handshake
	// is the last look at the file, so the next look is not due for a second.
	ok, blocked := handshake(t, &ctx, &prep, BLK_CLIENT_CRT, BLK_CLIENT_KEY)
	testing.expect(t, ok && !blocked)

	// The list changes, and a kick follows at once.
	_ = os.write_entire_file(path, transmute([]u8)string("0b02\n0a1b\n"))
	crl_changed, blocked_changed := srv_revocation_poll(&d)
	testing.expect(t, !crl_changed, "no crl-verify")
	testing.expect(t, blocked_changed)

	// The next handshake of that certificate is refused, as revoked.
	ok, blocked = handshake(t, &ctx, &prep, BLK_CLIENT_CRT, BLK_CLIENT_KEY)
	testing.expect(t, !ok)
	testing.expect(t, blocked)
	// Another client is not touched.
	ok, blocked = handshake(t, &ctx, &prep, BLK_HI_CRT, BLK_HI_KEY)
	testing.expect(t, ok && !blocked)

	// A kick when nothing changed does nothing.
	_, blocked_changed = srv_revocation_poll(&d)
	testing.expect(t, !blocked_changed)
}

@(test)
test_kick_poll_with_no_lists_is_quiet :: proc(t: ^testing.T) {
	d: Srv
	crl_changed, blocked_changed := srv_revocation_poll(&d)
	testing.expect(t, !crl_changed)
	testing.expect(t, !blocked_changed)
}
