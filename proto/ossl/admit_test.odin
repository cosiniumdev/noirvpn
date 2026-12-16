// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "core:strings"
import "core:testing"

// Tests of the second look at a client certificate (admit.odin). The block
// list PKI is the one of blocked_test.odin: the client 0A1B (2587) and the
// server certificate 0A1C. The CRL PKI is the one of crl_test.odin: the leaves
// GOOD 0BB9 (3001) and BAD 0BBA (3002) of one intermediate.

@(private = "file")
A_ROOT := #load("testdata/blk_root.crt.pem")
@(private = "file")
A_CLIENT_CRT := #load("testdata/blk_client.crt.pem")
@(private = "file")
A_CLIENT_KEY := #load("testdata/blk_client.key.pem")
@(private = "file")
A_TWO_CRT := #load("testdata/blk_two.crt.pem")
@(private = "file")
A_TWO_KEY := #load("testdata/blk_two.key.pem")
@(private = "file")
A_CRL_ROOT := #load("testdata/crl_root.crt.pem")
@(private = "file")
A_CRL_SUB := #load("testdata/crl_sub.crt.pem")
@(private = "file")
A_GOOD_CRT := #load("testdata/crl_good.crt.pem")
@(private = "file")
A_GOOD_KEY := #load("testdata/crl_good.key.pem")
@(private = "file")
A_BAD_CRT := #load("testdata/crl_bad.crt.pem")
@(private = "file")
A_BAD_KEY := #load("testdata/crl_bad.key.pem")
@(private = "file")
A_SUB_BAD := #load("testdata/crl_sub_bad.crl.pem")
@(private = "file")
A_SUB_EMPTY := #load("testdata/crl_sub_empty.crl.pem")
@(private = "file")
A_SUB_EXPIRED := #load("testdata/crl_sub_expired.crl.pem")
@(private = "file")
A_ROOT_SUB := #load("testdata/crl_root_sub.crl.pem")

@(private = "file")
Pair :: struct {
	cctx, sctx: Tls_Ctx,
	c, s:       Tls_Session,
}

@(private = "file")
pair_init :: proc(t: ^testing.T, p: ^Pair, ccfg, scfg: Tls_Config) -> bool {
	err: Error
	p.cctx, err = tls_ctx_create(ccfg)
	if !testing.expectf(t, err == .None, "client context: %v", err) {
		return false
	}
	p.sctx, err = tls_ctx_create(scfg)
	if !testing.expectf(t, err == .None, "server context: %v", err) {
		return false
	}
	p.c, err = tls_session_create(&p.cctx)
	if !testing.expectf(t, err == .None, "client session: %v", err) {
		return false
	}
	p.s, err = tls_session_create(&p.sctx)
	return testing.expectf(t, err == .None, "server session: %v", err)
}

@(private = "file")
pair_destroy :: proc(p: ^Pair) {
	tls_session_destroy(&p.c)
	tls_session_destroy(&p.s)
	tls_ctx_destroy(&p.cctx)
	tls_ctx_destroy(&p.sctx)
}

@(private = "file")
pair_done :: proc(t: ^testing.T, p: ^Pair, loc := #caller_location) -> bool {
	cs, ss := tls_loopback(&p.c, &p.s)
	return testing.expectf(t, cs == .Done && ss == .Done, "client %v (%s), server %v (%s)", cs, tls_last_error(&p.c), ss, tls_last_error(&p.s), loc = loc)
}

// ------------------------------------------------------------ block list PKI

@(private = "file")
block_client :: proc() -> Tls_Config {
	return Tls_Config{role = .Client, cert_pem = A_CLIENT_CRT, key_pem = A_CLIENT_KEY, min_version = .TLS_1_3, verify = .Chain, ca_pem = A_ROOT}
}

@(private = "file")
block_server :: proc() -> Tls_Config {
	return Tls_Config{role = .Server, cert_pem = A_TWO_CRT, key_pem = A_TWO_KEY, min_version = .TLS_1_3, verify = .Chain, ca_pem = A_ROOT, block_list = true, blocked_revision = 1}
}

@(private = "file")
keys_of :: proc(text: string) -> []Serial_Key {
	keys, _, problem := blocked_parse(transmute([]u8)text, context.temp_allocator)
	assert(problem == .None, "bad list in a test")
	return keys
}

// The block list of the engine after a change: 0A1B (the client) is on it.
@(private = "file")
now_blocking :: proc(revision: u64) -> Lists_Now {
	return Lists_Now{block = true, block_revision = revision, block_keys = keys_of("0a1b")}
}

@(test)
admit_unchanged_revision_admits :: proc(t: ^testing.T) {
	p: Pair
	defer pair_destroy(&p)
	if !pair_init(t, &p, block_client(), block_server()) || !pair_done(t, &p) {
		return
	}
	testing.expect_value(t, p.s.block_rev, u64(1))
	// The list names the client, but the revision is the one the session was
	// made with: the verify step has judged it, so there is no second look.
	now := now_blocking(1)
	testing.expect(t, tls_session_rejudge(&p.s, &now))
	testing.expect_value(t, tls_state(&p.s), Tls_State.Established)
	testing.expect(t, !tls_cert_revoked(&p.s))

	// With no list in the engine there is nothing to look at.
	none := Lists_Now{}
	testing.expect(t, tls_session_rejudge(&p.s, &none))
}

@(test)
admit_case_a_list_changes_after_the_verify_step :: proc(t: ^testing.T) {
	p: Pair
	defer pair_destroy(&p)
	if !pair_init(t, &p, block_client(), block_server()) || !pair_done(t, &p) {
		return
	}
	// The handshake passed with the list of revision 1 (empty). Now the engine
	// has revision 2, which blocks the client.
	now := now_blocking(2)
	testing.expect(t, !tls_session_rejudge(&p.s, &now))
	testing.expect_value(t, tls_state(&p.s), Tls_State.Failed)
	testing.expect(t, tls_cert_revoked(&p.s))
	testing.expect(t, tls_cert_blocked(&p.s))
	testing.expect(t, !tls_crl_failed(&p.s))
	text := tls_last_error(&p.s)
	testing.expectf(t, strings.has_prefix(text, "certificate revoked: it is on the block list from blocked-serials (") && strings.contains(text, "serial 2587") && strings.contains(text, "depth 0"), "text: %s", text)
}

@(test)
admit_case_b_session_made_before_the_change :: proc(t: ^testing.T) {
	p: Pair
	defer pair_destroy(&p)
	if !pair_init(t, &p, block_client(), block_server()) {
		return
	}
	// The session exists. The list changes (the engine has revision 2 and the
	// context is updated only at the next new session), and then the verify
	// step runs with the old list of the context.
	now := now_blocking(2)
	if !pair_done(t, &p) {
		return
	}
	testing.expect_value(t, p.sctx.block_revision, u64(1))
	testing.expect_value(t, p.s.block_rev, u64(1))
	testing.expect(t, !tls_session_rejudge(&p.s, &now))
	testing.expect(t, tls_cert_blocked(&p.s))
	testing.expect_value(t, tls_state(&p.s), Tls_State.Failed)

	// A session made after the context got the new list is judged by the
	// verify step itself, and so a second look is not needed.
	testing.expect_value(t, tls_ctx_set_blocked(&p.sctx, keys_of("0a1c"), 2), Error.None)
	tls_session_destroy(&p.c)
	tls_session_destroy(&p.s)
	err: Error
	p.c, err = tls_session_create(&p.cctx)
	testing.expect_value(t, err, Error.None)
	p.s, err = tls_session_create(&p.sctx)
	testing.expect_value(t, err, Error.None)
	if !pair_done(t, &p) {
		return
	}
	testing.expect_value(t, p.s.block_rev, u64(2))
	again := now_blocking(2)
	testing.expect(t, tls_session_rejudge(&p.s, &again))
}

@(test)
admit_list_that_is_not_blocking_admits :: proc(t: ^testing.T) {
	p: Pair
	defer pair_destroy(&p)
	if !pair_init(t, &p, block_client(), block_server()) || !pair_done(t, &p) {
		return
	}
	now := Lists_Now {
		block          = true,
		block_revision = 2,
		block_keys     = keys_of("0a1c\n0a1d"),
	}
	testing.expect(t, tls_session_rejudge(&p.s, &now))
	testing.expect_value(t, tls_state(&p.s), Tls_State.Established)
}

@(test)
admit_lost_block_list_refuses :: proc(t: ^testing.T) {
	p: Pair
	defer pair_destroy(&p)
	if !pair_init(t, &p, block_client(), block_server()) || !pair_done(t, &p) {
		return
	}
	now := Lists_Now {
		block          = true,
		block_revision = 2,
		block_lost     = true,
	}
	testing.expect(t, !tls_session_rejudge(&p.s, &now))
	testing.expect_value(t, tls_state(&p.s), Tls_State.Failed)
	testing.expect(t, tls_crl_failed(&p.s))
	testing.expect(t, !tls_cert_revoked(&p.s))
	testing.expect_value(t, tls_last_error(&p.s), "certificate verify failed: the block list from blocked-serials is not loaded")
}

@(private = "file")
Pin_Answer :: struct {
	verdict: Pin_Verdict,
}

@(private = "file")
pin_says :: proc "contextless" (peer: Peer_Key, user: rawptr) -> Pin_Verdict {
	return (^Pin_Answer)(user).verdict
}

@(test)
admit_pin_accepted_client_is_not_judged :: proc(t: ^testing.T) {
	// `.Pin_Or_Chain`: the key of the client is pinned, so the pin let it in.
	// The block list is for clients that the chain let in.
	a := Pin_Answer{.Accepted}
	scfg := block_server()
	scfg.verify = .Pin_Or_Chain
	scfg.pin_lookup = pin_says
	scfg.pin_user = &a
	p: Pair
	defer pair_destroy(&p)
	if !pair_init(t, &p, block_client(), scfg) || !pair_done(t, &p) {
		return
	}
	testing.expect_value(t, tls_peer_proof(&p.s), Peer_Proof.Pin)
	now := now_blocking(2)
	now.block_lost = true
	crl := Lists_Now {
		crl          = true,
		crl_revision = 2,
		crl_lost     = true,
	}
	testing.expect(t, tls_session_rejudge(&p.s, &now))
	testing.expect(t, tls_session_rejudge(&p.s, &crl))
	testing.expect_value(t, tls_state(&p.s), Tls_State.Established)

	// The same server with a client that the chain lets in is judged.
	a.verdict = .Unknown
	p2: Pair
	defer pair_destroy(&p2)
	if !pair_init(t, &p2, block_client(), scfg) || !pair_done(t, &p2) {
		return
	}
	testing.expect_value(t, tls_peer_proof(&p2.s), Peer_Proof.Chain)
	blocking := now_blocking(2)
	testing.expect(t, !tls_session_rejudge(&p2.s, &blocking))
	testing.expect(t, tls_cert_blocked(&p2.s))
}

@(test)
admit_pinned_and_none_modes_are_not_judged :: proc(t: ^testing.T) {
	// `.Pinned`: the pin is the only check.
	scfg := block_server()
	scfg.verify = .Pinned
	scfg.block_list = false
	scfg.pin_check = proc "contextless" (peer: Peer_Key, user: rawptr) -> bool {
		return true
	}
	p: Pair
	defer pair_destroy(&p)
	if !pair_init(t, &p, block_client(), scfg) || !pair_done(t, &p) {
		return
	}
	testing.expect_value(t, tls_peer_proof(&p.s), Peer_Proof.Pin)
	now := now_blocking(2)
	testing.expect(t, tls_session_rejudge(&p.s, &now))

	// `.None`: nothing is checked, and the client has no proof at all.
	ncfg := block_server()
	ncfg.verify = .None
	ncfg.block_list = false
	p2: Pair
	defer pair_destroy(&p2)
	if !pair_init(t, &p2, block_client(), ncfg) || !pair_done(t, &p2) {
		return
	}
	testing.expect_value(t, tls_peer_proof(&p2.s), Peer_Proof.None)
	testing.expect(t, tls_session_rejudge(&p2.s, &now))
	testing.expect_value(t, tls_state(&p2.s), Tls_State.Established)
}

@(test)
admit_session_that_is_not_up_is_left_alone :: proc(t: ^testing.T) {
	p: Pair
	defer pair_destroy(&p)
	if !pair_init(t, &p, block_client(), block_server()) {
		return
	}
	now := now_blocking(2)
	testing.expect(t, tls_session_rejudge(&p.s, &now), "a session in its handshake is not judged")
	testing.expect_value(t, tls_state(&p.s), Tls_State.Handshaking)
	empty: Tls_Session
	testing.expect(t, tls_session_rejudge(&empty, &now), "an empty session is not judged")
}

// ------------------------------------------------------------------ CRL PKI

@(private = "file")
chain_of :: proc(leaf: []u8) -> []u8 {
	out := make([dynamic]u8, 0, len(leaf) + len(A_CRL_SUB) + 1, context.temp_allocator)
	append(&out, ..leaf)
	append(&out, ..A_CRL_SUB)
	return out[:]
}

@(private = "file")
crl_pair :: proc(t: ^testing.T, p: ^Pair, leaf_crt, leaf_key, crl: []u8) -> bool {
	ccfg := Tls_Config{role = .Client, cert_pem = chain_of(leaf_crt), key_pem = leaf_key, min_version = .TLS_1_3, verify = .Chain, ca_pem = A_CRL_ROOT}
	scfg := Tls_Config{role = .Server, cert_pem = chain_of(A_GOOD_CRT), key_pem = A_GOOD_KEY, min_version = .TLS_1_3, verify = .Chain, ca_pem = A_CRL_ROOT, crl_pem = crl}
	return pair_init(t, p, ccfg, scfg) && pair_done(t, p)
}

@(test)
admit_crl_that_lists_the_client_refuses :: proc(t: ^testing.T) {
	p: Pair
	defer pair_destroy(&p)
	// The CRL at the start lists nobody.
	if !crl_pair(t, &p, A_BAD_CRT, A_BAD_KEY, A_SUB_EMPTY) {
		return
	}
	// The new revision lists BAD (3002).
	now := Lists_Now {
		crl          = true,
		crl_revision = 2,
		crl_pem      = A_SUB_BAD,
	}
	testing.expect(t, !tls_session_rejudge(&p.s, &now))
	testing.expect_value(t, tls_state(&p.s), Tls_State.Failed)
	testing.expect(t, tls_cert_revoked(&p.s))
	testing.expect(t, !tls_cert_blocked(&p.s))
	text := tls_last_error(&p.s)
	testing.expectf(t, strings.has_prefix(text, "certificate revoked (CN noir-test-crl-bad, serial 3002, depth 0"), "text: %s", text)
}

@(test)
admit_crl_unchanged_or_not_listing_admits :: proc(t: ^testing.T) {
	p: Pair
	defer pair_destroy(&p)
	if !crl_pair(t, &p, A_BAD_CRT, A_BAD_KEY, A_SUB_EMPTY) {
		return
	}
	// The same revision (the context got its list from its config: revision 0):
	// no look, although the text lists the client.
	testing.expect_value(t, p.s.crl_rev, u64(0))
	same := Lists_Now {
		crl          = true,
		crl_revision = 0,
		crl_pem      = A_SUB_BAD,
	}
	testing.expect(t, tls_session_rejudge(&p.s, &same))

	// A new revision that does not list the client (3001 is GOOD).
	p2: Pair
	defer pair_destroy(&p2)
	if !crl_pair(t, &p2, A_GOOD_CRT, A_GOOD_KEY, A_SUB_EMPTY) {
		return
	}
	other := Lists_Now {
		crl          = true,
		crl_revision = 2,
		crl_pem      = A_SUB_BAD,
	}
	testing.expect(t, tls_session_rejudge(&p2.s, &other))
	testing.expect_value(t, tls_state(&p2.s), Tls_State.Established)

	// The leaf is judged by the CRLs of its issuer: a CRL of the root does not
	// name it, and the intermediate is not looked at again.
	root := Lists_Now {
		crl          = true,
		crl_revision = 3,
		crl_pem      = A_ROOT_SUB,
	}
	testing.expect(t, tls_session_rejudge(&p2.s, &root))
}

@(test)
admit_crl_expired_lost_or_broken_refuses :: proc(t: ^testing.T) {
	// A CRL of the issuer that has expired.
	p: Pair
	defer pair_destroy(&p)
	if !crl_pair(t, &p, A_GOOD_CRT, A_GOOD_KEY, A_SUB_EMPTY) {
		return
	}
	expired := Lists_Now {
		crl          = true,
		crl_revision = 2,
		crl_pem      = A_SUB_EXPIRED,
	}
	testing.expect(t, !tls_session_rejudge(&p.s, &expired))
	testing.expect(t, tls_crl_failed(&p.s))
	testing.expect(t, !tls_cert_revoked(&p.s))
	testing.expectf(t, strings.contains(tls_last_error(&p.s), "the CRL has expired"), "text: %s", tls_last_error(&p.s))

	// The list is lost.
	p2: Pair
	defer pair_destroy(&p2)
	if !crl_pair(t, &p2, A_GOOD_CRT, A_GOOD_KEY, A_SUB_EMPTY) {
		return
	}
	lost := Lists_Now {
		crl          = true,
		crl_revision = 2,
		crl_lost     = true,
	}
	testing.expect(t, !tls_session_rejudge(&p2.s, &lost))
	testing.expect(t, tls_crl_failed(&p2.s))
	testing.expect_value(t, tls_last_error(&p2.s), "certificate verify failed: the CRL is not loaded")

	// A text with no CRL, or with one that cannot be read, refuses.
	for text in ([]string{"not a CRL", "-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----\n"}) {
		p3: Pair
		defer pair_destroy(&p3)
		if !crl_pair(t, &p3, A_GOOD_CRT, A_GOOD_KEY, A_SUB_EMPTY) {
			return
		}
		broken := Lists_Now {
			crl          = true,
			crl_revision = 2,
			crl_pem      = transmute([]u8)text,
		}
		testing.expectf(t, !tls_session_rejudge(&p3.s, &broken), "'%s' was admitted", text)
		testing.expect_value(t, tls_state(&p3.s), Tls_State.Failed)
	}
}

@(private = "file")
asks_3001 :: proc "contextless" (serial_dec: string, depth: int, user: rawptr) -> bool {
	return depth == 0 && serial_dec == "3001"
}

@(test)
admit_revoked_check_is_asked_every_time :: proc(t: ^testing.T) {
	// `crl-verify DIR dir` has no revision: the check is asked about the leaf
	// at each admission.
	p: Pair
	defer pair_destroy(&p)
	if !crl_pair(t, &p, A_GOOD_CRT, A_GOOD_KEY, A_SUB_EMPTY) {
		return
	}
	now := Lists_Now {
		revoked_check = asks_3001,
	}
	testing.expect(t, !tls_session_rejudge(&p.s, &now))
	testing.expect(t, tls_cert_revoked(&p.s))
	testing.expectf(t, strings.has_prefix(tls_last_error(&p.s), "certificate revoked (CN "), "text: %s", tls_last_error(&p.s))
	testing.expect(t, strings.contains(tls_last_error(&p.s), "serial 3001"))

	p2: Pair
	defer pair_destroy(&p2)
	if !crl_pair(t, &p2, A_BAD_CRT, A_BAD_KEY, A_SUB_EMPTY) {
		return
	}
	testing.expect(t, tls_session_rejudge(&p2.s, &now), "3002 is not named by the check")
	testing.expect_value(t, tls_state(&p2.s), Tls_State.Established)
}
