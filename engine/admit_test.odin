// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package engine

import "core:fmt"
import "core:os"
import "core:strings"
import "core:testing"
import "noir:proto/ossl"

// Tests of `tls_admit_server` (blocked.odin): the second look at a client
// certificate when the server admits the session. The PKI is the block list
// PKI of proto/ossl: the client has serial 0A1B (2587 in decimal).

@(private = "file")
A_ROOT := #load("../proto/ossl/testdata/blk_root.crt.pem")
@(private = "file")
A_CLIENT_CRT := #load("../proto/ossl/testdata/blk_client.crt.pem")
@(private = "file")
A_CLIENT_KEY := #load("../proto/ossl/testdata/blk_client.key.pem")
@(private = "file")
A_TWO_CRT := #load("../proto/ossl/testdata/blk_two.crt.pem")
@(private = "file")
A_TWO_KEY := #load("../proto/ossl/testdata/blk_two.key.pem")

@(private = "file")
Rig :: struct {
	cctx, sctx: ossl.Tls_Ctx,
	c, s:       ossl.Tls_Session,
	path:       string,
	bs:         Blocked_State,
	prep:       Tls_Prep,
}

@(private = "file")
rig_path :: proc(name: string) -> string {
	dir, err := os.temp_directory(context.temp_allocator)
	if err != nil || dir == "" {
		dir = "/tmp"
	}
	return fmt.aprintf("%s/noirvpn-admit-test-%d-%s", dir, os.get_pid(), name)
}

// A server with the block list in `path`, a client with the certificate 0A1B,
// and one session each. The server context is brought to the list the way the
// hook of the session layer does it before a new session.
@(private = "file")
rig_init :: proc(t: ^testing.T, r: ^Rig, name, text: string) -> bool {
	r.path = rig_path(name)
	_ = os.write_entire_file(r.path, transmute([]u8)text)
	errors: [dynamic]string
	defer {
		for e in errors {
			delete(e)
		}
		delete(errors)
	}
	if !testing.expect(t, blocked_init(&r.bs, r.path, &errors)) {
		return false
	}
	r.prep.blocked = &r.bs
	scfg := ossl.Tls_Config {
		role             = .Server,
		cert_pem         = A_TWO_CRT,
		key_pem          = A_TWO_KEY,
		min_version      = .TLS_1_3,
		verify           = .Chain,
		ca_pem           = A_ROOT,
		block_list       = true,
		blocked          = r.bs.keys,
		blocked_revision = r.bs.revision,
	}
	ccfg := ossl.Tls_Config {
		role        = .Client,
		cert_pem    = A_CLIENT_CRT,
		key_pem     = A_CLIENT_KEY,
		min_version = .TLS_1_3,
		verify      = .Chain,
		ca_pem      = A_ROOT,
	}
	err: ossl.Error
	r.sctx, err = ossl.tls_ctx_create(scfg)
	if !testing.expectf(t, err == .None, "server context: %v", err) {
		return false
	}
	r.cctx, err = ossl.tls_ctx_create(ccfg)
	return testing.expectf(t, err == .None, "client context: %v", err)
}

// New sessions of both sides, as the session layer makes them.
@(private = "file")
rig_sessions :: proc(t: ^testing.T, r: ^Rig) -> bool {
	ossl.tls_session_destroy(&r.c)
	ossl.tls_session_destroy(&r.s)
	tls_prepare_server(&r.prep, &r.sctx)
	err: ossl.Error
	r.c, err = ossl.tls_session_create(&r.cctx)
	if !testing.expectf(t, err == .None, "client session: %v", err) {
		return false
	}
	r.s, err = ossl.tls_session_create(&r.sctx)
	return testing.expectf(t, err == .None, "server session: %v", err)
}

@(private = "file")
rig_done :: proc(t: ^testing.T, r: ^Rig, loc := #caller_location) -> bool {
	cs, ss := ossl.tls_loopback(&r.c, &r.s)
	return testing.expectf(t, cs == .Done && ss == .Done, "client %v (%s), server %v (%s)", cs, ossl.tls_last_error(&r.c), ss, ossl.tls_last_error(&r.s), loc = loc)
}

@(private = "file")
rig_destroy :: proc(r: ^Rig) {
	ossl.tls_session_destroy(&r.c)
	ossl.tls_session_destroy(&r.s)
	ossl.tls_ctx_destroy(&r.cctx)
	ossl.tls_ctx_destroy(&r.sctx)
	blocked_destroy(&r.bs)
	os.remove(r.path)
	delete(r.path)
}

// The file changes, and the once-a-second limit of the look is over. A test
// gives the new text another size: the look sees the size, the time and the inode.
@(private = "file")
rig_write :: proc(r: ^Rig, text: string) {
	_ = os.write_entire_file(r.path, transmute([]u8)text)
	r.bs.last_ns = 0
}

@(test)
test_admit_unchanged_list_admits :: proc(t: ^testing.T) {
	r: Rig
	defer rig_destroy(&r)
	if !rig_init(t, &r, "same.txt", "0a1c\n") || !rig_sessions(t, &r) || !rig_done(t, &r) {
		return
	}
	testing.expect(t, tls_admit_server(&r.prep, &r.s))
	testing.expect_value(t, ossl.tls_state(&r.s), ossl.Tls_State.Established)

	// The file changed, and the new list does not name the client.
	rig_write(&r, "0a1c\n0a1d\n")
	testing.expect(t, tls_admit_server(&r.prep, &r.s))
	testing.expect_value(t, ossl.tls_state(&r.s), ossl.Tls_State.Established)
}

@(test)
test_admit_case_a_file_changes_after_the_verify_step :: proc(t: ^testing.T) {
	r: Rig
	defer rig_destroy(&r)
	if !rig_init(t, &r, "a.txt", "0a1c\n") || !rig_sessions(t, &r) || !rig_done(t, &r) {
		return
	}
	// The handshake passed. Then the operator blocks the client.
	rig_write(&r, "0a1b\n0a1c\n")
	testing.expect(t, !tls_admit_server(&r.prep, &r.s))
	testing.expect_value(t, ossl.tls_state(&r.s), ossl.Tls_State.Failed)
	testing.expect(t, ossl.tls_cert_revoked(&r.s))
	testing.expect(t, ossl.tls_cert_blocked(&r.s))
	text := ossl.tls_last_error(&r.s)
	testing.expectf(t, strings.contains(text, "on the block list from blocked-serials") && strings.contains(text, "serial 2587"), "text: %s", text)
}

@(test)
test_admit_case_b_session_made_before_the_change :: proc(t: ^testing.T) {
	r: Rig
	defer rig_destroy(&r)
	if !rig_init(t, &r, "b.txt", "0a1c\n") || !rig_sessions(t, &r) {
		return
	}
	// The sessions exist. The file changes before the verify step, but no new
	// session has been made, so the context keeps the old list: the handshake
	// passes.
	rig_write(&r, "0a1b\n0a1c\n")
	if !rig_done(t, &r) {
		return
	}
	testing.expect_value(t, r.sctx.block_revision, u64(1))
	testing.expect(t, !tls_admit_server(&r.prep, &r.s))
	testing.expect(t, ossl.tls_cert_blocked(&r.s))

	// A session made now gets the new list and is refused by its handshake.
	if !rig_sessions(t, &r) {
		return
	}
	_, ss := ossl.tls_loopback(&r.c, &r.s)
	testing.expect_value(t, ss, ossl.Handshake_Status.Failed)
	testing.expect(t, ossl.tls_cert_blocked(&r.s))
}

@(test)
test_admit_lost_file_refuses :: proc(t: ^testing.T) {
	r: Rig
	defer rig_destroy(&r)
	if !rig_init(t, &r, "lost.txt", "0a1c\n") || !rig_sessions(t, &r) || !rig_done(t, &r) {
		return
	}
	os.remove(r.path)
	r.bs.last_ns = 0
	testing.expect(t, !tls_admit_server(&r.prep, &r.s))
	testing.expect(t, ossl.tls_crl_failed(&r.s))
	testing.expect(t, strings.contains(ossl.tls_last_error(&r.s), "the block list from blocked-serials is not loaded"))
}

@(test)
test_admit_without_lists_admits :: proc(t: ^testing.T) {
	r: Rig
	defer rig_destroy(&r)
	if !rig_init(t, &r, "none.txt", "0a1c\n") || !rig_sessions(t, &r) || !rig_done(t, &r) {
		return
	}
	// The file now names the client, but a server with no list in use never
	// asks to judge.
	rig_write(&r, "0a1b\n0a1c\n")
	empty := Tls_Prep{}
	testing.expect(t, tls_admit_server(&empty, &r.s))
	off := Blocked_State{}
	p := Tls_Prep {
		blocked = &off,
	}
	testing.expect(t, tls_admit_server(&p, &r.s))
	testing.expect_value(t, ossl.tls_state(&r.s), ossl.Tls_State.Established)
}

@(test)
test_admit_crl_state_is_read_into_the_look :: proc(t: ^testing.T) {
	r: Rig
	defer rig_destroy(&r)
	if !rig_init(t, &r, "crl.txt", "0a1c\n") || !rig_sessions(t, &r) || !rig_done(t, &r) {
		return
	}
	// A CRL list that was lost after the session was made.
	cs := Crl_State {
		on       = true,
		revision = 3,
		lost     = true,
	}
	r.prep.crl = &cs
	testing.expect(t, !tls_admit_server(&r.prep, &r.s))
	testing.expect(t, ossl.tls_crl_failed(&r.s))
	testing.expect_value(t, ossl.tls_last_error(&r.s), "certificate verify failed: the CRL is not loaded")
}

@(test)
test_admit_crl_directory_is_asked_each_time :: proc(t: ^testing.T) {
	// `crl-verify DIR dir`: a file named by the serial number (decimal) revokes.
	r: Rig
	defer rig_destroy(&r)
	if !rig_init(t, &r, "dir.txt", "0a1c\n") || !rig_sessions(t, &r) || !rig_done(t, &r) {
		return
	}
	dir := rig_path("crldir")
	defer delete(dir)
	testing.expect(t, os.make_directory(dir) == nil)
	defer os.remove(dir)
	cs := Crl_State {
		on   = true,
		dir  = true,
		path = dir,
	}
	r.prep.crl = &cs
	testing.expect(t, tls_admit_server(&r.prep, &r.s), "no file for the serial: admitted")

	entry := fmt.aprintf("%s/2587", dir)
	defer delete(entry)
	_ = os.write_entire_file(entry, nil)
	defer os.remove(entry)
	testing.expect(t, !tls_admit_server(&r.prep, &r.s))
	testing.expect(t, ossl.tls_cert_revoked(&r.s))
	testing.expect(t, !ossl.tls_cert_blocked(&r.s))
}
