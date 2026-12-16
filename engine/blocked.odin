// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package engine

import "core:fmt"
import "core:os"
import "core:time"
import "noir:proto/ossl"
import "noir:proto/session"

// `blocked-serials FILE` (server): the serial numbers of client certificates
// that the server refuses. The format is in `ossl.blocked_parse`.
//
// The daemon reads the file at start. A file that is missing or has a bad line
// is a start-up error (`blocked_init`). Before each new TLS session, which is a
// connection or a renegotiation, `blocked_prepare` looks at the file (at most
// once a second, like `crl-verify`). If it changed, the list is read again and
// every TLS context gets its own copy. If the file cannot be read, the list is
// lost: every certificate that a chain check accepts is refused until a later
// read works (`ossl.tls_ctx_blocked_lost`). The check is in the verify path of
// the TLS contexts, so no handshake skips it.
//
// The same thread rule as in crl.odin: this runs on the thread that runs the
// TLS handshakes, and a context never changes during a handshake.

Blocked_State :: struct {
	on:       bool, // `blocked-serials` is set (and applies: there is a chain check)
	path:     string,
	keys:     []ossl.Serial_Key, // the list in force: sorted (owned)
	revision: u64, // grows with each change of the list (and when it is lost)
	lost:     bool,
	loaded:   Crl_Stat,
	last_ns:  i64,
}

blocked_destroy :: proc(bs: ^Blocked_State) {
	delete(bs.keys)
	bs^ = {}
}

// What a server sets up for the TLS contexts: the two lists that the contexts
// load before each new session.
Tls_Prep :: struct {
	crl:     ^Crl_State,
	blocked: ^Blocked_State,
}

// Reads the file at start. Adds the reason to `errors` and returns false when
// the file cannot be used. The path is borrowed: it must outlive the state.
blocked_init :: proc(bs: ^Blocked_State, path: string, errors: ^[dynamic]string) -> bool {
	bs^ = {}
	bs.on = true
	bs.path = path
	bs.revision = 1
	bs.loaded = crl_stat(path) // before the read: a change in between is seen at the next look
	keys, why, ok := blocked_read(path)
	if !ok {
		append(errors, fmt.aprintf("blocked-serials: cannot read %s: %s", path, why))
		return false
	}
	bs.keys = keys
	return true
}

// Reads and parses the file. `why` (a temp allocated text) says what is wrong.
@(private = "file")
blocked_read :: proc(path: string) -> (keys: []ossl.Serial_Key, why: string, ok: bool) {
	st := crl_stat(path)
	if st.ok && st.size > ossl.BLOCKED_TEXT_MAX {
		return nil, ossl.blocked_problem_text(.Too_Big), false
	}
	data, rerr := os.read_entire_file(path, context.allocator)
	if rerr != nil {
		delete(data)
		return nil, crl_stat_why(path) if !st.ok else fmt.tprintf("%v", rerr), false
	}
	defer delete(data)
	list, line, problem := ossl.blocked_parse(data)
	if problem != .None {
		if line == 0 {
			return nil, ossl.blocked_problem_text(problem), false
		}
		return nil, fmt.tprintf("line %d: %s", line, ossl.blocked_problem_text(problem)), false
	}
	return list, "", true
}

blocked_log_start :: proc(bs: ^Blocked_State) {
	if bs.on {
		logf(.Info, "blocked-serials: %d serial(s) loaded from %s", len(bs.keys), bs.path)
	}
}

// The list is lost: log it once and let every context refuse.
@(private = "file")
blocked_lose :: proc(bs: ^Blocked_State, why: string) -> (changed: bool) {
	if bs.lost {
		return false
	}
	bs.lost = true
	bs.revision += 1
	logf(.Error, "blocked-serials: cannot read %s: %s; every client that is checked by its chain will be refused until the list can be loaded", bs.path, why)
	return true
}

// Looks at the file and loads it again when needed. `force`: skip the
// once-a-second limit. Returns true if the list or its state changed.
blocked_poll :: proc(bs: ^Blocked_State, force := false) -> (changed: bool) {
	if !bs.on {
		return false
	}
	now := time.tick_now()._nsec
	if !force && !crl_poll_due(bs.last_ns, now) {
		return false
	}
	bs.last_ns = now
	cur := crl_stat(bs.path)
	switch crl_decide(bs.loaded, bs.lost, cur) {
	case .Keep:
		return false
	case .Lose:
		return blocked_lose(bs, crl_stat_why(bs.path))
	case .Reload:
	}
	keys, why, ok := blocked_read(bs.path)
	if !ok {
		return blocked_lose(bs, why)
	}
	delete(bs.keys)
	bs.keys = keys
	bs.loaded = cur
	bs.revision += 1
	was_lost := bs.lost
	bs.lost = false
	if was_lost {
		logf(.Notice, "blocked-serials: %s was reloaded: %d serial(s)", bs.path, len(keys))
	} else {
		logf(.Notice, "blocked-serials: %s changed: %d serial(s) loaded", bs.path, len(keys))
	}
	return true
}

// Brings the context to the list that is in force.
blocked_prepare :: proc(bs: ^Blocked_State, ctx: ^ossl.Tls_Ctx) {
	if !bs.on {
		return
	}
	blocked_poll(bs)
	if ctx.block_revision == bs.revision {
		return
	}
	if bs.lost {
		ossl.tls_ctx_blocked_lost(ctx)
		ctx.block_revision = bs.revision
		return
	}
	if err := ossl.tls_ctx_set_blocked(ctx, bs.keys, bs.revision); err != .None {
		// Not expected: the list was checked when it was read. Refuse everyone.
		logf(.Error, "blocked-serials: the TLS library cannot use the list: %v; every client that is checked by its chain will be refused until the list loads", err)
		ossl.tls_ctx_blocked_lost(ctx)
		ctx.block_revision = bs.revision
	}
}

// The hook of the session layer for a server: runs before each new TLS session.
tls_prepare_server :: proc(user: rawptr, ctx: ^ossl.Tls_Ctx) {
	p := (^Tls_Prep)(user)
	if p.crl != nil {
		crl_prepare(p.crl, ctx)
	}
	if p.blocked != nil {
		blocked_prepare(p.blocked, ctx)
	}
}

// The admit hook of the session layer for a server (`session.Config.tls_admit`).
// A list can change while a client is in its handshake or waits for the login.
// The hook looks at the files (at most once a second) and, if the list in
// force is not the one that the TLS session started with, judges the client
// certificate again (`ossl.tls_session_rejudge`). A directory of serial
// numbers has no revision: it is asked every time.
tls_admit_server :: proc(user: rawptr, sess: ^ossl.Tls_Session) -> bool {
	p := (^Tls_Prep)(user)
	now: ossl.Lists_Now
	if p.blocked != nil && p.blocked.on {
		blocked_poll(p.blocked)
		now.block = true
		now.block_revision = p.blocked.revision
		now.block_keys = p.blocked.keys
		now.block_lost = p.blocked.lost
	}
	if p.crl != nil && p.crl.on {
		if p.crl.dir {
			now.revoked_check = crl_dir_check
			now.revoked_user = p.crl
		} else {
			crl_poll(p.crl)
			now.crl = true
			now.crl_revision = p.crl.revision
			now.crl_pem = p.crl.pem
			now.crl_lost = p.crl.lost
		}
	}
	return ossl.tls_session_rejudge(sess, &now)
}

// Puts `crl-verify` and `blocked-serials` in the session config of a server.
// The lists apply only with a chain check (`.Chain` or `.Pin_Or_Chain`).
revocation_server_config :: proc(c: ^session.Server_Config, p: ^Tls_Prep) {
	if p.crl != nil {
		crl_server_config(c, p.crl)
	}
	if c.verify != .Chain && c.verify != .Pin_Or_Chain {
		return
	}
	blocked_on := p.blocked != nil && p.blocked.on
	if blocked_on {
		c.block_list = true
		c.blocked = p.blocked.keys
		c.blocked_revision = p.blocked.revision
	}
	if blocked_on || (p.crl != nil && p.crl.on) {
		c.tls_prepare = tls_prepare_server
		c.tls_prepare_user = p
		c.tls_admit = tls_admit_server
	}
}
