// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package session

import "core:strings"
import "core:testing"
import "core:time"
import "noir:proto/ossl"

// Tests of `Config.tls_admit`: a server judges the client certificate again
// when it admits the session (the key-method message, and before the keys go
// live). The hook of these tests plays the engine: it names the serial number
// of the client certificate on a block list with a new revision.

@(private = "file")
Probe :: struct {
	calls:     int,
	// The first call that sees the changed list (1 is the key-method message,
	// 2 is the gate before the keys go live). 0: the list never changes.
	change_at: int,
	keys:      [1]ossl.Serial_Key,
}

// The revision of the session is 0 (its context has no block list), so any
// other number is a change.
@(private = "file")
probe_hook :: proc(user: rawptr, sess: ^ossl.Tls_Session) -> bool {
	p := (^Probe)(user)
	p.calls += 1
	serial: [ossl.SERIAL_BYTES_MAX]u8
	n, ok := ossl.tls_peer_serial(sess, &serial)
	if ok {
		p.keys[0] = {}
		copy(p.keys[0][ossl.SERIAL_BYTES_MAX - n:], serial[:n])
	}
	now := ossl.Lists_Now {
		block      = true,
		block_keys = p.keys[:],
	}
	if p.change_at != 0 && p.calls >= p.change_at {
		now.block_revision = 7
	}
	return ossl.tls_session_rejudge(sess, &now)
}

@(private = "file")
probe_duo :: proc(o: Duo_Opts, p: ^Probe) -> ^Duo {
	d := duo_new(o)
	if d != nil {
		d.scfg.tls_admit = probe_hook
		d.scfg.tls_prepare_user = p
	}
	return d
}

@(test)
duo_admit_unchanged_list_admits :: proc(t: ^testing.T) {
	p := Probe{}
	d := probe_duo({mode = .Tls_Crypt}, &p)
	if d == nil {
		return
	}
	defer duo_free(d)
	testing.expect_value(t, duo_start(d), Error.None)
	testing.expect(t, duo_run(d, duo_all_up, 60 * time.Second), "the session did not come up")
	sl := duo_slot(d)
	testing.expect_value(t, sl.s.state, State.Up)
	testing.expect_value(t, duo_count(sl.ev[:], sl.ev_n, .Auth_Request), 1)
	// Asked at the key-method message and before the keys went live.
	testing.expect(t, p.calls >= 2, "the hook was not asked twice")
	duo_expect_echo(t, d)
}

@(test)
duo_admit_refuses_at_the_key_method_message :: proc(t: ^testing.T) {
	// The list changed after the verify step: the login is never asked.
	p := Probe {
		change_at = 1,
	}
	d := probe_duo({mode = .Tls_Crypt}, &p)
	if d == nil {
		return
	}
	defer duo_free(d)
	testing.expect_value(t, duo_start(d), Error.None)
	testing.expect(t, duo_run(d, duo_both_done, 30 * time.Second), "no end")
	sl := duo_slot(d)
	testing.expect_value(t, sl.s.state, State.Failed)
	testing.expect_value(t, session_fail_reason(&sl.s), Fail_Reason.Cert_Revoked)
	testing.expect_value(t, duo_count(sl.ev[:], sl.ev_n, .Auth_Request), 0)
	testing.expect_value(t, duo_count(sl.ev[:], sl.ev_n, .Up), 0)
	ev, ok := duo_last(sl.ev[:], sl.ev_n, .Failed)
	if testing.expect(t, ok, "no Failed event") {
		text := event_text(&ev)
		testing.expectf(t, strings.has_prefix(text, "certificate revoked: it is on the block list from blocked-serials ("), "text: %s", text)
	}
	testing.expect(t, d.peers[0].c.state != State.Up, "the client came up")
}

@(test)
duo_admit_refuses_after_a_late_login_reply :: proc(t: ^testing.T) {
	// The list is the old one at the key-method message and changes while the
	// login waits (the harness answers a few seconds later).
	p := Probe {
		change_at = 2,
	}
	d := probe_duo({mode = .Tls_Crypt, policy = .Pending}, &p)
	if d == nil {
		return
	}
	defer duo_free(d)
	testing.expect_value(t, duo_start(d), Error.None)
	testing.expect(t, duo_run(d, duo_both_done, 60 * time.Second), "no end")
	sl := duo_slot(d)
	testing.expect_value(t, sl.s.state, State.Failed)
	testing.expect_value(t, session_fail_reason(&sl.s), Fail_Reason.Cert_Revoked)
	testing.expect_value(t, duo_count(sl.ev[:], sl.ev_n, .Auth_Request), 1)
	testing.expect_value(t, duo_count(sl.ev[:], sl.ev_n, .Up), 0)
	testing.expect_value(t, p.calls, 2)
	testing.expect(t, d.peers[0].c.state != State.Up, "the client came up")
}

@(test)
duo_admit_refuses_with_an_immediate_login_reply :: proc(t: ^testing.T) {
	// The same change, and a login that is answered at once.
	p := Probe {
		change_at = 2,
	}
	d := probe_duo({mode = .Tls_Crypt_V2}, &p)
	if d == nil {
		return
	}
	defer duo_free(d)
	testing.expect_value(t, duo_start(d), Error.None)
	testing.expect(t, duo_run(d, duo_both_done, 60 * time.Second), "no end")
	sl := duo_slot(d)
	testing.expect_value(t, session_fail_reason(&sl.s), Fail_Reason.Cert_Revoked)
	testing.expect_value(t, duo_count(sl.ev[:], sl.ev_n, .Up), 0)
}

@(test)
duo_admit_does_not_judge_a_client_that_a_pin_accepted :: proc(t: ^testing.T) {
	// `.Pinned`: the pin is the check, so a changed list does not apply.
	p := Probe {
		change_at = 1,
	}
	d := probe_duo({mode = .Tls_Crypt, pinned = true}, &p)
	if d == nil {
		return
	}
	defer duo_free(d)
	testing.expect_value(t, duo_start(d), Error.None)
	testing.expect(t, duo_run(d, duo_all_up, 60 * time.Second), "the session did not come up")
	sl := duo_slot(d)
	testing.expect_value(t, sl.s.state, State.Up)
	testing.expect(t, p.calls >= 2, "the hook was not asked")
	duo_expect_echo(t, d)
}
