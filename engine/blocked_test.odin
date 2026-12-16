// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package engine

import "core:fmt"
import "core:os"
import "core:testing"
import "noir:proto/ossl"
import "noir:proto/session"

// A server certificate and its CA of the test PKI of proto/ossl.
@(private = "file")
BLK_ROOT := #load("../proto/ossl/testdata/blk_root.crt.pem")
@(private = "file")
BLK_TWO_CRT := #load("../proto/ossl/testdata/blk_two.crt.pem")
@(private = "file")
BLK_TWO_KEY := #load("../proto/ossl/testdata/blk_two.key.pem")

@(private = "file")
tmp_dir :: proc() -> string {
	dir, err := os.temp_directory(context.temp_allocator)
	return dir if err == nil && dir != "" else "/tmp"
}

@(private = "file")
tmp_path :: proc(name: string) -> string {
	return fmt.aprintf("%s/noirvpn-blocked-test-%d-%s", tmp_dir(), os.get_pid(), name)
}

@(private = "file")
tmp_file :: proc(name: string, text: string) -> string {
	path := tmp_path(name)
	_ = os.write_entire_file(path, transmute([]u8)text)
	return path
}

@(private = "file")
free_strings :: proc(l: ^[dynamic]string) {
	for s in l {
		delete(s)
	}
	delete(l^)
}

@(private = "file")
key_of :: proc(hex_digits: string) -> ossl.Serial_Key {
	keys, _, problem := ossl.blocked_parse(transmute([]u8)hex_digits, context.temp_allocator)
	assert(problem == .None && len(keys) == 1)
	return keys[0]
}

// ---- the start ----

@(test)
test_blocked_init_good_file :: proc(t: ^testing.T) {
	path := tmp_file("good.txt", "# the block list\n0A1B\n\n00:c0:ff:ee:12  # ann\n")
	defer delete(path)
	defer os.remove(path)
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, blocked_init(&bs, path, &errors))
	testing.expect_value(t, len(errors), 0)
	testing.expect(t, bs.on)
	testing.expect(t, !bs.lost)
	testing.expect(t, bs.loaded.ok)
	testing.expect_value(t, len(bs.keys), 2)
	if len(bs.keys) == 2 {
		testing.expect(t, bs.keys[0] == key_of("a1b"))
		testing.expect(t, bs.keys[1] == key_of("c0ffee12"))
	}
}

@(test)
test_blocked_init_empty_file_is_valid :: proc(t: ^testing.T) {
	for text, i in ([]string{"", "\n", "# nobody is blocked\n"}) {
		path := tmp_file(fmt.tprintf("empty%d.txt", i), text)
		defer delete(path)
		defer os.remove(path)
		errors: [dynamic]string
		defer free_strings(&errors)
		bs: Blocked_State
		defer blocked_destroy(&bs)
		testing.expectf(t, blocked_init(&bs, path, &errors), "case %d: %v", i, errors)
		testing.expect_value(t, len(errors), 0)
		testing.expect_value(t, len(bs.keys), 0)
		testing.expect(t, bs.on)
	}
}

@(test)
test_blocked_init_missing_file :: proc(t: ^testing.T) {
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, !blocked_init(&bs, "/nonexistent/blocked.txt", &errors))
	testing.expect_value(t, len(errors), 1)
	testing.expectf(t, len(errors) == 1 && errors[0] == "blocked-serials: cannot read /nonexistent/blocked.txt: no such file", "%v", errors)
}

@(test)
test_blocked_init_bad_lines :: proc(t: ^testing.T) {
	cases := [?]struct {
		text: string,
		why:  string,
	} {
		{"0a1b\nzz\n", "line 2: it has a character that is not a hex digit"},
		{"0a1b\n\n:\n", "line 3: it has no hex digit"},
		{"1" + "ff" + "ffffffffffffffffffffffffffffffffffffffff" + "\n", "line 1: the serial is longer than 20 bytes"},
		{"0x0a1b\n", "line 1: it has a character that is not a hex digit"},
	}
	for c, i in cases {
		path := tmp_file(fmt.tprintf("bad%d.txt", i), c.text)
		defer delete(path)
		defer os.remove(path)
		errors: [dynamic]string
		defer free_strings(&errors)
		bs: Blocked_State
		defer blocked_destroy(&bs)
		testing.expectf(t, !blocked_init(&bs, path, &errors), "case %d should fail", i)
		testing.expect_value(t, len(errors), 1)
		want := fmt.tprintf("blocked-serials: cannot read %s: %s", path, c.why)
		testing.expectf(t, len(errors) == 1 && errors[0] == want, "case %d: %v", i, errors)
		testing.expect_value(t, len(bs.keys), 0)
	}
}

@(test)
test_blocked_init_directory_is_an_error :: proc(t: ^testing.T) {
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, !blocked_init(&bs, tmp_dir(), &errors))
	testing.expect_value(t, len(errors), 1)
}

// ---- the look at the file ----

@(test)
test_blocked_poll_off_does_nothing :: proc(t: ^testing.T) {
	bs: Blocked_State
	testing.expect(t, !blocked_poll(&bs, true))
	testing.expect_value(t, bs.revision, u64(0))
}

@(test)
test_blocked_poll_reloads_loses_and_recovers :: proc(t: ^testing.T) {
	path := tmp_file("poll.txt", "0a1b\n")
	defer delete(path)
	defer os.remove(path)
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, blocked_init(&bs, path, &errors))
	rev := bs.revision

	// Nothing changed.
	testing.expect(t, !blocked_poll(&bs, true))
	testing.expect_value(t, bs.revision, rev)

	// A new serial (the size differs, so the change is seen at once).
	_ = os.write_entire_file(path, transmute([]u8)string("0a1b\n0a1c\n"))
	testing.expect(t, blocked_poll(&bs, true))
	testing.expect_value(t, len(bs.keys), 2)
	testing.expect_value(t, bs.revision, rev + 1)
	testing.expect(t, !bs.lost)

	// A bad line: the list is lost (the old list is not used any more), and once.
	_ = os.write_entire_file(path, transmute([]u8)string("0a1b\n0a1c\nnot a serial\n"))
	testing.expect(t, blocked_poll(&bs, true))
	testing.expect(t, bs.lost)
	testing.expect_value(t, bs.revision, rev + 2)
	testing.expect(t, !blocked_poll(&bs, true), "the same bad file says nothing new")
	testing.expect_value(t, bs.revision, rev + 2)

	// The file is gone: still lost.
	os.remove(path)
	testing.expect(t, !blocked_poll(&bs, true))
	testing.expect(t, bs.lost)

	// A good file: loaded again.
	_ = os.write_entire_file(path, transmute([]u8)string("c0ffee12\n"))
	testing.expect(t, blocked_poll(&bs, true))
	testing.expect(t, !bs.lost)
	testing.expect_value(t, bs.revision, rev + 3)
	testing.expect_value(t, len(bs.keys), 1)

	// The file goes away while the list is good: lost at once.
	os.remove(path)
	testing.expect(t, blocked_poll(&bs, true))
	testing.expect(t, bs.lost)
	testing.expect_value(t, bs.revision, rev + 4)

	// An empty file is a good list: nobody is blocked.
	_ = os.write_entire_file(path, nil)
	testing.expect(t, blocked_poll(&bs, true))
	testing.expect(t, !bs.lost)
	testing.expect_value(t, len(bs.keys), 0)
}

@(test)
test_blocked_poll_sees_a_file_that_was_replaced :: proc(t: ^testing.T) {
	// An atomic replace (write a new file, rename it over the old one) keeps the
	// size and may keep the time of the change; the file number differs.
	path := tmp_file("swap.txt", "0a1b\n")
	defer delete(path)
	defer os.remove(path)
	other := tmp_file("swap-new.txt", "0a1c\n")
	defer delete(other)
	defer os.remove(other)
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, blocked_init(&bs, path, &errors))
	testing.expect(t, bs.keys[0] == key_of("a1b"))

	testing.expect(t, os.rename(other, path) == nil)
	testing.expect(t, blocked_poll(&bs, true))
	testing.expect_value(t, len(bs.keys), 1)
	if len(bs.keys) == 1 {
		testing.expect(t, bs.keys[0] == key_of("a1c"))
	}
}

@(test)
test_blocked_poll_looks_once_a_second :: proc(t: ^testing.T) {
	path := tmp_file("rate.txt", "0a1b\n")
	defer delete(path)
	defer os.remove(path)
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, blocked_init(&bs, path, &errors))
	// The first look is due at once and it sees nothing new.
	testing.expect(t, !blocked_poll(&bs))
	// The file changes, but the next look is not due yet.
	_ = os.write_entire_file(path, transmute([]u8)string("0a1b\n0a1c\n"))
	testing.expect(t, !blocked_poll(&bs))
	testing.expect_value(t, len(bs.keys), 1)
	// `force` skips the limit.
	testing.expect(t, blocked_poll(&bs, true))
	testing.expect_value(t, len(bs.keys), 2)
}

// ---- the TLS context ----

@(private = "file")
server_ctx :: proc(t: ^testing.T, bs: ^Blocked_State) -> (ctx: ossl.Tls_Ctx, ok: bool) {
	cfg := ossl.Tls_Config {
		role             = .Server,
		cert_pem         = BLK_TWO_CRT,
		key_pem          = BLK_TWO_KEY,
		min_version      = .TLS_1_3,
		verify           = .Chain,
		ca_pem           = BLK_ROOT,
		block_list       = true,
		blocked          = bs.keys,
		blocked_revision = bs.revision,
	}
	err: ossl.Error
	ctx, err = ossl.tls_ctx_create(cfg)
	return ctx, testing.expectf(t, err == .None, "context: %v", err)
}

@(test)
test_blocked_prepare_gives_the_context_the_list :: proc(t: ^testing.T) {
	path := tmp_file("ctx.txt", "0a1b\n")
	defer delete(path)
	defer os.remove(path)
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, blocked_init(&bs, path, &errors))
	ctx, ok := server_ctx(t, &bs)
	if !ok {
		return
	}
	defer ossl.tls_ctx_destroy(&ctx)
	testing.expect_value(t, ctx.block_revision, bs.revision)

	// Nothing changed: the context keeps its list.
	blocked_prepare(&bs, &ctx)
	testing.expect_value(t, ctx.block_revision, bs.revision)

	// The file changes: the next session gets the new list. `blocked_prepare`
	// looks at the file at most once a second, so make the look due.
	_ = os.write_entire_file(path, transmute([]u8)string("0a1b\n0a1c\n"))
	bs.last_ns = 0
	rev := bs.revision
	blocked_prepare(&bs, &ctx)
	testing.expect_value(t, bs.revision, rev + 1)
	testing.expect_value(t, ctx.block_revision, rev + 1)
	testing.expect(t, !ossl.tls_ctx_is_blocked_lost(&ctx))

	// The file is lost: the context refuses everyone.
	os.remove(path)
	bs.last_ns = 0
	blocked_prepare(&bs, &ctx)
	testing.expect(t, bs.lost)
	testing.expect_value(t, ctx.block_revision, bs.revision)
	testing.expect(t, ossl.tls_ctx_is_blocked_lost(&ctx))

	// The file is back.
	_ = os.write_entire_file(path, transmute([]u8)string("c0ffee12\n"))
	bs.last_ns = 0
	blocked_prepare(&bs, &ctx)
	testing.expect(t, !bs.lost)
	testing.expect_value(t, ctx.block_revision, bs.revision)
	testing.expect(t, !ossl.tls_ctx_is_blocked_lost(&ctx))
}

@(test)
test_blocked_prepare_off_leaves_the_context :: proc(t: ^testing.T) {
	bs: Blocked_State
	ctx := ossl.Tls_Ctx {
		block_revision = 7,
	}
	blocked_prepare(&bs, &ctx)
	testing.expect_value(t, ctx.block_revision, u64(7))
}

@(test)
test_tls_prepare_server_runs_both_lists :: proc(t: ^testing.T) {
	path := tmp_file("prep.txt", "0a1b\n")
	defer delete(path)
	defer os.remove(path)
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, blocked_init(&bs, path, &errors))
	ctx, ok := server_ctx(t, &bs)
	if !ok {
		return
	}
	defer ossl.tls_ctx_destroy(&ctx)
	// A server with a block list only: no CRL state.
	p := Tls_Prep {
		blocked = &bs,
	}
	_ = os.write_entire_file(path, transmute([]u8)string("0a1b\n0a1c\n"))
	bs.last_ns = 0
	tls_prepare_server(&p, &ctx)
	testing.expect_value(t, ctx.block_revision, bs.revision)
	testing.expect_value(t, bs.revision, u64(2))
}

// ---- the session config ----

@(private = "file")
config_for :: proc(verify: ossl.Peer_Verify, bs: ^Blocked_State, p: ^Tls_Prep) -> (c: session.Server_Config) {
	c.verify = verify
	p.blocked = bs
	revocation_server_config(&c, p)
	return
}

@(test)
test_revocation_server_config_by_mode :: proc(t: ^testing.T) {
	path := tmp_file("mode.txt", "0a1b\n")
	defer delete(path)
	defer os.remove(path)
	errors: [dynamic]string
	defer free_strings(&errors)
	bs: Blocked_State
	defer blocked_destroy(&bs)
	testing.expect(t, blocked_init(&bs, path, &errors))

	// A chain check: the list and the hook are set.
	for mode in ([]ossl.Peer_Verify{.Chain, .Pin_Or_Chain}) {
		p: Tls_Prep
		c := config_for(mode, &bs, &p)
		testing.expectf(t, c.block_list, "%v", mode)
		testing.expect_value(t, len(c.blocked), 1)
		testing.expect_value(t, c.blocked_revision, bs.revision)
		testing.expect(t, c.tls_prepare != nil)
		testing.expect(t, c.tls_prepare_user == rawptr(&p))
		testing.expect(t, c.tls_admit != nil)
	}
	// No chain check: the list does not apply.
	for mode in ([]ossl.Peer_Verify{.Pinned, .None}) {
		p: Tls_Prep
		c := config_for(mode, &bs, &p)
		testing.expectf(t, !c.block_list, "%v", mode)
		testing.expect(t, c.tls_prepare == nil)
		testing.expect(t, c.tls_admit == nil)
	}
	// Not set: nothing to prepare.
	off: Blocked_State
	p: Tls_Prep
	c := config_for(.Chain, &off, &p)
	testing.expect(t, !c.block_list)
	testing.expect(t, c.tls_prepare == nil)
	testing.expect(t, c.tls_admit == nil)
}
