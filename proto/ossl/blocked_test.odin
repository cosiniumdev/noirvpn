// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "core:fmt"
import "core:strings"
import "core:testing"

// Tests of the block list (blocked.odin). The PKI is in testdata (see gen.sh,
// `block`): a root with serial 0A1B, leaves 0A1B (the same as its root), 0A1C and
// C0FFEE12, and an intermediate (0B01) with a leaf (0B02). The CRL PKI of
// crl_test.odin is used for the tests with CRLs.

@(private = "file")
BLK_ROOT := #load("testdata/blk_root.crt.pem")
@(private = "file")
BLK_SUB := #load("testdata/blk_sub.crt.pem")
@(private = "file")
BLK_CLIENT_CRT := #load("testdata/blk_client.crt.pem")
@(private = "file")
BLK_CLIENT_KEY := #load("testdata/blk_client.key.pem")
@(private = "file")
BLK_TWO_CRT := #load("testdata/blk_two.crt.pem")
@(private = "file")
BLK_TWO_KEY := #load("testdata/blk_two.key.pem")
@(private = "file")
BLK_HI_CRT := #load("testdata/blk_hi.crt.pem")
@(private = "file")
BLK_HI_KEY := #load("testdata/blk_hi.key.pem")
@(private = "file")
BLK_DEEP_CRT := #load("testdata/blk_deep.crt.pem")
@(private = "file")
BLK_DEEP_KEY := #load("testdata/blk_deep.key.pem")
@(private = "file")
CRL_ROOT_PEM := #load("testdata/crl_root.crt.pem")
@(private = "file")
CRL_SUB_PEM := #load("testdata/crl_sub.crt.pem")
@(private = "file")
CRL_GOOD_CRT := #load("testdata/crl_good.crt.pem")
@(private = "file")
CRL_GOOD_KEY := #load("testdata/crl_good.key.pem")
@(private = "file")
CRL_BAD_CRT := #load("testdata/crl_bad.crt.pem")
@(private = "file")
CRL_BAD_KEY := #load("testdata/crl_bad.key.pem")
@(private = "file")
CRL_LONG_CRT := #load("testdata/crl_long.crt.pem")
@(private = "file")
CRL_SUB_BAD := #load("testdata/crl_sub_bad.crl.pem")

// ----------------------------------------------------------------- the text

@(private = "file")
key_of_hex :: proc(hex_digits: string) -> Serial_Key {
	key, has, problem := parse_serial_line(transmute([]u8)hex_digits)
	assert(has && problem == .None, "bad serial in a test")
	return key
}

@(private = "file")
parse_ok :: proc(t: ^testing.T, text: string, loc := #caller_location) -> (keys: []Serial_Key, ok: bool) {
	k, line, problem := blocked_parse(transmute([]u8)text, context.temp_allocator)
	ok = testing.expectf(t, problem == .None, "line %d: %s", line, blocked_problem_text(problem), loc = loc)
	return k, ok
}

@(private = "file")
expect_bad :: proc(t: ^testing.T, text: string, want_line: int, want: Blocked_Problem, loc := #caller_location) {
	keys, line, problem := blocked_parse(transmute([]u8)text, context.temp_allocator)
	testing.expectf(t, problem == want && line == want_line, "'%s': got problem %v at line %d, want %v at line %d", text, problem, line, want, want_line, loc = loc)
	testing.expect(t, keys == nil, "a bad text gives no list", loc = loc)
}

@(test)
blocked_parse_forms_of_one_serial :: proc(t: ^testing.T) {
	want := Serial_Key{}
	want[SERIAL_BYTES_MAX - 2] = 0x0a
	want[SERIAL_BYTES_MAX - 1] = 0x1b
	// Case, colons, leading zeros and an odd number of digits do not count.
	for text in ([]string{"0A1B", "0a1b", "A1B", "a:1b", "0a:1b", "00:0A:1B", "000000000000A1B", "0:a:1:b", "  0a1b  ", "\t0A1B\r"}) {
		keys, ok := parse_ok(t, text)
		if ok && testing.expectf(t, len(keys) == 1, "'%s': %d serials", text, len(keys)) {
			testing.expectf(t, keys[0] == want, "'%s': got %v", text, keys[0])
		}
	}
	// A serial of 20 bytes uses the whole key.
	keys, ok := parse_ok(t, "01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14")
	if ok && testing.expect_value(t, len(keys), 1) {
		for i in 0 ..< SERIAL_BYTES_MAX {
			testing.expect_value(t, keys[0][i], u8(i + 1))
		}
	}
}

@(test)
blocked_parse_lines :: proc(t: ^testing.T) {
	text := "# the block list\n\n  0A1B  # ann laptop\n\t0a1c\r\n# 0a1d is not in the list\n0A1B\nC0FFEE12"
	keys, ok := parse_ok(t, text)
	if !ok {
		return
	}
	// Sorted by number, and the duplicate 0A1B is gone.
	if testing.expect_value(t, len(keys), 3) {
		testing.expect(t, keys[0] == key_of_hex("0a1b"))
		testing.expect(t, keys[1] == key_of_hex("0a1c"))
		testing.expect(t, keys[2] == key_of_hex("c0ffee12"))
	}
	// Numbers, not text: 9 sorts after 10 in text order.
	keys, ok = parse_ok(t, "ff\n0100\n9\n")
	if ok && testing.expect_value(t, len(keys), 3) {
		testing.expect(t, keys[0] == key_of_hex("9"))
		testing.expect(t, keys[1] == key_of_hex("ff"))
		testing.expect(t, keys[2] == key_of_hex("0100"))
	}
}

@(test)
blocked_parse_empty_text_is_a_valid_list :: proc(t: ^testing.T) {
	for text in ([]string{"", "\n", "\n\n  \n", "# only a comment", "# one\n# two\n   # three\n"}) {
		keys, ok := parse_ok(t, text)
		if ok {
			testing.expectf(t, len(keys) == 0, "'%s': %d serials", text, len(keys))
		}
	}
}

@(test)
blocked_parse_zero_serial :: proc(t: ^testing.T) {
	// The number 0 is a serial like any other: it is a number with only zeros.
	for text in ([]string{"0", "00", "00:00", "0000000000000000000000000000000000000000000000"}) {
		keys, ok := parse_ok(t, text)
		if ok && testing.expect_value(t, len(keys), 1) {
			testing.expect(t, keys[0] == Serial_Key{})
		}
	}
}

@(test)
blocked_parse_bad_lines :: proc(t: ^testing.T) {
	// The line number is 1-based. A bad line refuses the whole list.
	expect_bad(t, "zz", 1, .Bad_Byte)
	expect_bad(t, "0a1b\n0a 1b\n", 2, .Bad_Byte)
	expect_bad(t, "0a1b,0a1c", 1, .Bad_Byte)
	expect_bad(t, "0x0a1b", 1, .Bad_Byte)
	expect_bad(t, "-0a1b", 1, .Bad_Byte)
	expect_bad(t, "0a\x001b", 1, .Bad_Byte)
	expect_bad(t, "0a1b\n\n\n0a1g\n", 4, .Bad_Byte)
	expect_bad(t, "0a1b\n:\n", 2, .No_Digits)
	expect_bad(t, ":::", 1, .No_Digits)
	// A comment hides what comes after "#", so a bad byte there is fine.
	_, ok := parse_ok(t, "0a1b # zz, 0x")
	testing.expect(t, ok)
}

@(test)
blocked_parse_serial_length :: proc(t: ^testing.T) {
	forty := strings.repeat("f", 2 * SERIAL_BYTES_MAX, context.temp_allocator)
	keys, ok := parse_ok(t, forty)
	if ok && testing.expect_value(t, len(keys), 1) {
		for b in keys[0] {
			testing.expect_value(t, b, u8(0xff))
		}
	}
	// Leading zeros are not part of the number: they do not make it longer.
	zeros := strings.repeat("0", 30, context.temp_allocator)
	keys, ok = parse_ok(t, strings.concatenate({zeros, forty}, context.temp_allocator))
	if ok {
		testing.expect_value(t, len(keys), 1)
	}
	expect_bad(t, strings.concatenate({"1", forty}, context.temp_allocator), 1, .Too_Long)
	expect_bad(t, strings.concatenate({"0a1b\n", "1", forty, "\n"}, context.temp_allocator), 2, .Too_Long)
	// With colons too.
	expect_bad(t, "01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15", 1, .Too_Long)
}

@(test)
blocked_parse_big_text_is_refused :: proc(t: ^testing.T) {
	big := make([]u8, BLOCKED_TEXT_MAX + 1)
	defer delete(big)
	for &b in big {
		b = '\n'
	}
	keys, line, problem := blocked_parse(big)
	testing.expect_value(t, problem, Blocked_Problem.Too_Big)
	testing.expect_value(t, line, 0)
	testing.expect(t, keys == nil)
}

@(test)
blocked_parse_many_serials_and_search :: proc(t: ^testing.T) {
	sb := strings.builder_make(context.temp_allocator)
	// Descending numbers, every third one: the parse sorts them.
	for i := 90_000; i > 0; i -= 3 {
		fmt.sbprintf(&sb, "%x\n", i)
	}
	keys, ok := parse_ok(t, strings.to_string(sb))
	if !ok || !testing.expect_value(t, len(keys), 30_000) {
		return
	}
	testing.expect(t, serials_sorted(keys))
	for i := 3; i <= 90_000; i += 3 {
		if !block_find(keys, key_of_hex(fmt.tprintf("%x", i))) {
			testing.expectf(t, false, "%d is in the list", i)
			return
		}
	}
	for i in ([]int{1, 2, 4, 89_999, 90_001, 100_000, 0}) {
		testing.expectf(t, !block_find(keys, key_of_hex(fmt.tprintf("%x", i))), "%d is not in the list", i)
	}
	testing.expect(t, !block_find(nil, key_of_hex("1")))
}

// ----------------------------------------------------- the serial of a certificate

@(private = "file")
cert_serial_key :: proc(t: ^testing.T, pem: []u8, loc := #caller_location) -> (key: Serial_Key, ok: bool) {
	bio := pem_bio(pem)
	if !testing.expect(t, bio != nil, loc = loc) {
		return {}, false
	}
	defer BIO_free(bio)
	x := PEM_read_bio_X509(bio, nil, no_password, nil)
	if !testing.expect(t, x != nil, loc = loc) {
		return {}, false
	}
	defer X509_free(x)
	return serial_key_of(x)
}

@(test)
blocked_serial_of_a_certificate :: proc(t: ^testing.T) {
	cases := [?]struct {
		pem:  []u8,
		want: string,
	} {
		{BLK_ROOT, "0a1b"},
		{BLK_CLIENT_CRT, "0a1b"},
		{BLK_TWO_CRT, "0a1c"},
		// A serial with the high bit set has a zero byte before it in DER.
		{BLK_HI_CRT, "c0ffee12"},
		{BLK_SUB, "0b01"},
		{CRL_GOOD_CRT, "bb9"},
		// 20 bytes.
		{CRL_LONG_CRT, "0102030405060708090a0b0c0d0e0f1011121314"},
	}
	for c in cases {
		key, ok := cert_serial_key(t, c.pem)
		if testing.expect(t, ok) {
			testing.expectf(t, key == key_of_hex(c.want), "want %s, got %v", c.want, key)
		}
	}
}

// ----------------------------------------------------------------- handshakes

@(private = "file")
Both :: struct {
	cctx, sctx: Tls_Ctx,
	c, s:       Tls_Session,
}

@(private = "file")
both_init :: proc(t: ^testing.T, b: ^Both, ccfg, scfg: Tls_Config) -> bool {
	err: Error
	b.cctx, err = tls_ctx_create(ccfg)
	if !testing.expectf(t, err == .None, "client context: %v", err) {
		return false
	}
	b.sctx, err = tls_ctx_create(scfg)
	if !testing.expectf(t, err == .None, "server context: %v", err) {
		return false
	}
	return both_sessions(t, b)
}

// New sessions of the same two contexts: a renegotiation or a new connection.
@(private = "file")
both_sessions :: proc(t: ^testing.T, b: ^Both) -> bool {
	tls_session_destroy(&b.c)
	tls_session_destroy(&b.s)
	err: Error
	b.c, err = tls_session_create(&b.cctx)
	if !testing.expectf(t, err == .None, "client session: %v", err) {
		return false
	}
	b.s, err = tls_session_create(&b.sctx)
	return testing.expectf(t, err == .None, "server session: %v", err)
}

@(private = "file")
both_destroy :: proc(b: ^Both) {
	tls_session_destroy(&b.c)
	tls_session_destroy(&b.s)
	tls_ctx_destroy(&b.cctx)
	tls_ctx_destroy(&b.sctx)
}

@(private = "file")
expect_done :: proc(t: ^testing.T, b: ^Both, loc := #caller_location) {
	cs, ss := tls_loopback(&b.c, &b.s)
	testing.expectf(t, cs == .Done && ss == .Done, "client %v (%s), server %v (%s)", cs, tls_last_error(&b.c), ss, tls_last_error(&b.s), loc = loc)
}

@(private = "file")
expect_refused :: proc(t: ^testing.T, b: ^Both, loc := #caller_location) -> string {
	_, ss := tls_loopback(&b.c, &b.s)
	testing.expect_value(t, ss, Handshake_Status.Failed, loc = loc)
	return tls_last_error(&b.s)
}

// The client of the block list PKI.
@(private = "file")
client_cfg :: proc(crt, key: []u8) -> Tls_Config {
	return Tls_Config{role = .Client, cert_pem = crt, key_pem = key, min_version = .TLS_1_3, verify = .Chain, ca_pem = BLK_ROOT}
}

// The server of the block list PKI with a block list. `keys` is the first list.
@(private = "file")
server_cfg :: proc(keys: []Serial_Key) -> Tls_Config {
	return Tls_Config{role = .Server, cert_pem = BLK_TWO_CRT, key_pem = BLK_TWO_KEY, min_version = .TLS_1_3, verify = .Chain, ca_pem = BLK_ROOT, block_list = true, blocked = keys, blocked_revision = 1}
}

@(private = "file")
list_of :: proc(serials: ..string) -> []Serial_Key {
	out := make([dynamic]Serial_Key, context.temp_allocator)
	for s in serials {
		append(&out, key_of_hex(s))
	}
	slice_sort(out[:])
	return out[:]
}

@(private = "file")
slice_sort :: proc(keys: []Serial_Key) {
	for i in 1 ..< len(keys) {
		for j := i; j > 0 && serial_compare(keys[j - 1], keys[j]) > 0; j -= 1 {
			keys[j - 1], keys[j] = keys[j], keys[j - 1]
		}
	}
}

@(test)
blocked_leaf_on_the_list_is_refused_as_revoked :: proc(t: ^testing.T) {
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(BLK_CLIENT_CRT, BLK_CLIENT_KEY), server_cfg(list_of("0a1b"))) {
		return
	}
	text := expect_refused(t, &b)
	testing.expect(t, tls_cert_revoked(&b.s), "a blocked certificate ends as a revoked one")
	testing.expect(t, tls_cert_blocked(&b.s))
	testing.expect(t, !tls_cert_rule_failed(&b.s))
	testing.expect(t, !tls_crl_failed(&b.s))
	testing.expectf(t, text == "certificate revoked: it is on the block list from blocked-serials (CN blk-client, serial 2587, depth 0)", "text: %s", text)
}

@(test)
blocked_other_serials_pass :: proc(t: ^testing.T) {
	// The list holds other serials, and an empty list holds none.
	for keys in ([][]Serial_Key{list_of("0a1c", "ff"), list_of("0a1d"), list_of("1b0a"), list_of()}) {
		b: Both
		defer both_destroy(&b)
		if !both_init(t, &b, client_cfg(BLK_CLIENT_CRT, BLK_CLIENT_KEY), server_cfg(keys)) {
			return
		}
		expect_done(t, &b)
		testing.expect(t, !tls_cert_blocked(&b.s))
	}
}

@(test)
blocked_serial_with_high_bit_and_other_forms :: proc(t: ^testing.T) {
	// The number is the same with a zero byte before it, a colon form or other case.
	for text in ([]string{"c0ffee12", "00C0FFEE12", "C0:FF:EE:12", "00:c0:ff:ee:12"}) {
		keys, line, problem := blocked_parse(transmute([]u8)text, context.temp_allocator)
		testing.expect_value(t, problem, Blocked_Problem.None)
		testing.expect_value(t, line, 0)
		b: Both
		defer both_destroy(&b)
		if !both_init(t, &b, client_cfg(BLK_HI_CRT, BLK_HI_KEY), server_cfg(keys)) {
			return
		}
		expect_refused(t, &b)
		testing.expect(t, tls_cert_blocked(&b.s), text)
	}
}

@(test)
blocked_judges_the_leaf_only :: proc(t: ^testing.T) {
	// The root has serial 0A1B and the client of the same root has serial 0A1C
	// (blk_two): the serial of the root on the list does not block the client.
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(BLK_TWO_CRT, BLK_TWO_KEY), server_cfg(list_of("0a1b"))) {
		return
	}
	expect_done(t, &b)

	// The same serial as the root, but this certificate is a leaf: it is blocked.
	b2: Both
	defer both_destroy(&b2)
	if !both_init(t, &b2, client_cfg(BLK_CLIENT_CRT, BLK_CLIENT_KEY), server_cfg(list_of("0a1b"))) {
		return
	}
	expect_refused(t, &b2)
	testing.expect(t, tls_cert_blocked(&b2.s))

	// An intermediate CA (0B01) on the list does not block its leaf (0B02).
	chain := make([dynamic]u8, context.temp_allocator)
	append(&chain, ..BLK_DEEP_CRT)
	append(&chain, ..BLK_SUB)
	b3: Both
	defer both_destroy(&b3)
	if !both_init(t, &b3, client_cfg(chain[:], BLK_DEEP_KEY), server_cfg(list_of("0b01", "0a1b"))) {
		return
	}
	expect_done(t, &b3)

	// The leaf on the list blocks it.
	b4: Both
	defer both_destroy(&b4)
	if !both_init(t, &b4, client_cfg(chain[:], BLK_DEEP_KEY), server_cfg(list_of("0b02"))) {
		return
	}
	text := expect_refused(t, &b4)
	testing.expect(t, tls_cert_blocked(&b4.s))
	testing.expectf(t, strings.contains(text, "CN blk-deep") && strings.contains(text, "serial 2818"), "text: %s", text)
}

@(test)
blocked_list_changes_for_the_next_session :: proc(t: ^testing.T) {
	// A block added while the server runs: the next handshake of the same
	// context (a new connection or a renegotiation) refuses the certificate.
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(BLK_CLIENT_CRT, BLK_CLIENT_KEY), server_cfg(list_of())) {
		return
	}
	expect_done(t, &b)
	testing.expect_value(t, b.sctx.block_revision, u64(1))

	testing.expect_value(t, tls_ctx_set_blocked(&b.sctx, list_of("0a1b"), 2), Error.None)
	testing.expect_value(t, b.sctx.block_revision, u64(2))
	if !both_sessions(t, &b) {
		return
	}
	expect_refused(t, &b)
	testing.expect(t, tls_cert_blocked(&b.s))

	// The block is lifted.
	testing.expect_value(t, tls_ctx_set_blocked(&b.sctx, list_of("0a1c"), 3), Error.None)
	if !both_sessions(t, &b) {
		return
	}
	expect_done(t, &b)
}

@(test)
blocked_set_copies_the_list :: proc(t: ^testing.T) {
	keys := list_of("0a1b")
	own := make([]Serial_Key, len(keys))
	copy(own, keys)
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(BLK_CLIENT_CRT, BLK_CLIENT_KEY), server_cfg(own)) {
		return
	}
	// The caller may free or change its list: the context has its own copy.
	own[0] = {}
	delete(own)
	expect_refused(t, &b)
	testing.expect(t, tls_cert_blocked(&b.s))
}

@(test)
blocked_lost_list_refuses_everyone_until_a_new_list :: proc(t: ^testing.T) {
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(BLK_TWO_CRT, BLK_TWO_KEY), server_cfg(list_of("0a1b"))) {
		return
	}
	expect_done(t, &b)
	tls_ctx_blocked_lost(&b.sctx)
	testing.expect(t, tls_ctx_is_blocked_lost(&b.sctx))
	if !both_sessions(t, &b) {
		return
	}
	text := expect_refused(t, &b)
	testing.expectf(t, text == "certificate verify failed: the block list from blocked-serials is not loaded", "text: %s", text)
	// It counts as a failure of the list, not as a revoked certificate.
	testing.expect(t, tls_crl_failed(&b.s))
	testing.expect(t, !tls_cert_revoked(&b.s))
	testing.expect(t, !tls_cert_blocked(&b.s))

	// A good list ends it.
	testing.expect_value(t, tls_ctx_set_blocked(&b.sctx, list_of("0a1b"), 5), Error.None)
	testing.expect(t, !tls_ctx_is_blocked_lost(&b.sctx))
	if !both_sessions(t, &b) {
		return
	}
	expect_done(t, &b)
}

@(test)
blocked_list_must_be_sorted :: proc(t: ^testing.T) {
	// A search in a list that is not in order could miss a serial, so it is refused.
	unsorted := []Serial_Key{key_of_hex("0b"), key_of_hex("0a")}
	_, err := tls_ctx_create(server_cfg(unsorted))
	testing.expect_value(t, err, Error.Bad_Argument)
	dup := []Serial_Key{key_of_hex("0a"), key_of_hex("0a")}
	_, err = tls_ctx_create(server_cfg(dup))
	testing.expect_value(t, err, Error.Bad_Argument)

	ctx, cerr := tls_ctx_create(server_cfg(list_of("0a")))
	defer tls_ctx_destroy(&ctx)
	if testing.expect_value(t, cerr, Error.None) {
		testing.expect_value(t, tls_ctx_set_blocked(&ctx, unsorted, 2), Error.Bad_Argument)
		testing.expect_value(t, ctx.block_revision, u64(1))
		// The list that was there stays.
		testing.expect_value(t, len(ctx.block.keys), 1)
	}
	// A context with no block list cannot get one.
	plain, perr := tls_ctx_create(client_cfg(BLK_CLIENT_CRT, BLK_CLIENT_KEY))
	defer tls_ctx_destroy(&plain)
	testing.expect_value(t, perr, Error.None)
	testing.expect_value(t, tls_ctx_set_blocked(&plain, list_of("0a"), 1), Error.Bad_Argument)
	tls_ctx_blocked_lost(&plain)
	testing.expect(t, !tls_ctx_is_blocked_lost(&plain))
}

@(test)
blocked_works_without_crl_and_with_crl :: proc(t: ^testing.T) {
	// The CRL PKI: root, intermediate 2001, leaves good 3001 and bad 3002.
	chain :: proc(leaf: []u8) -> []u8 {
		out := make([dynamic]u8, context.temp_allocator)
		append(&out, ..leaf)
		append(&out, ..CRL_SUB_PEM)
		return out[:]
	}
	cfg :: proc(role: Tls_Role, crt, key, crl: []u8, keys: []Serial_Key) -> Tls_Config {
		return Tls_Config{role = role, cert_pem = chain(crt), key_pem = key, min_version = .TLS_1_3, verify = .Chain, ca_pem = CRL_ROOT_PEM, crl_pem = crl, block_list = len(keys) > 0 || role == .Server, blocked = keys}
	}
	// 3001 (good) on the list, a CRL that revokes 3002 only.
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, cfg(.Client, CRL_GOOD_CRT, CRL_GOOD_KEY, nil, nil), cfg(.Server, CRL_GOOD_CRT, CRL_GOOD_KEY, CRL_SUB_BAD, list_of("bb9"))) {
		return
	}
	text := expect_refused(t, &b)
	testing.expect(t, tls_cert_blocked(&b.s))
	testing.expectf(t, strings.contains(text, "block list") && strings.contains(text, "serial 3001"), "text: %s", text)

	// 3002 (bad) is revoked by the CRL: the text is the one of the CRL.
	b2: Both
	defer both_destroy(&b2)
	if !both_init(t, &b2, cfg(.Client, CRL_BAD_CRT, CRL_BAD_KEY, nil, nil), cfg(.Server, CRL_GOOD_CRT, CRL_GOOD_KEY, CRL_SUB_BAD, list_of("bb9"))) {
		return
	}
	text2 := expect_refused(t, &b2)
	testing.expect(t, tls_cert_revoked(&b2.s))
	testing.expect(t, !tls_cert_blocked(&b2.s))
	testing.expectf(t, strings.has_prefix(text2, "certificate revoked (CN noir-test-crl-bad, serial 3002"), "text: %s", text2)

	// A serial that neither the list nor the CRL names passes.
	b3: Both
	defer both_destroy(&b3)
	if !both_init(t, &b3, cfg(.Client, CRL_GOOD_CRT, CRL_GOOD_KEY, nil, nil), cfg(.Server, CRL_GOOD_CRT, CRL_GOOD_KEY, CRL_SUB_BAD, list_of("bbb"))) {
		return
	}
	expect_done(t, &b3)

	// The intermediate (2001) on the list does not block the leaf, with a CRL either.
	b4: Both
	defer both_destroy(&b4)
	if !both_init(t, &b4, cfg(.Client, CRL_GOOD_CRT, CRL_GOOD_KEY, nil, nil), cfg(.Server, CRL_GOOD_CRT, CRL_GOOD_KEY, CRL_SUB_BAD, list_of("7d1"))) {
		return
	}
	expect_done(t, &b4)
}

@(private = "file")
revoke_3001 :: proc "contextless" (serial_dec: string, depth: int, user: rawptr) -> bool {
	return serial_dec == "3001"
}

@(test)
blocked_works_with_a_revoked_check :: proc(t: ^testing.T) {
	// `crl-verify DIR dir` is a `revoked_check`: it asks about each certificate of the chain.
	chain :: proc(leaf: []u8) -> []u8 {
		out := make([dynamic]u8, context.temp_allocator)
		append(&out, ..leaf)
		append(&out, ..CRL_SUB_PEM)
		return out[:]
	}
	cfg :: proc(role: Tls_Role, crt, key: []u8, keys: []Serial_Key) -> Tls_Config {
		return Tls_Config{role = role, cert_pem = chain(crt), key_pem = key, min_version = .TLS_1_3, verify = .Chain, ca_pem = CRL_ROOT_PEM, revoked_check = revoke_3001 if role == .Server else nil, block_list = role == .Server, blocked = keys}
	}
	// 3002 is on the list, 3001 is revoked by the check, 3003 would pass.
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, cfg(.Client, CRL_BAD_CRT, CRL_BAD_KEY, nil), cfg(.Server, CRL_GOOD_CRT, CRL_GOOD_KEY, list_of("bba"))) {
		return
	}
	expect_refused(t, &b)
	testing.expect(t, tls_cert_blocked(&b.s))

	b2: Both
	defer both_destroy(&b2)
	if !both_init(t, &b2, cfg(.Client, CRL_GOOD_CRT, CRL_GOOD_KEY, nil), cfg(.Server, CRL_GOOD_CRT, CRL_GOOD_KEY, list_of("bba"))) {
		return
	}
	expect_refused(t, &b2)
	testing.expect(t, tls_cert_revoked(&b2.s))
	testing.expect(t, !tls_cert_blocked(&b2.s))
}

@(test)
blocked_serial_of_20_bytes_fits_the_key :: proc(t: ^testing.T) {
	key, ok := cert_serial_key(t, CRL_LONG_CRT)
	testing.expect(t, ok)
	testing.expect(t, block_find(list_of("0102030405060708090a0b0c0d0e0f1011121314"), key))
	testing.expect(t, !block_find(list_of("0102030405060708090a0b0c0d0e0f1011121315"), key))
	testing.expect(t, !block_find(list_of("0a0b0c0d0e0f1011121314"), key))
}

// ------------------------------------------------------- pin or chain

@(private = "file")
Lookup_Answer :: struct {
	verdict: Pin_Verdict,
}

@(private = "file")
answer :: proc "contextless" (peer: Peer_Key, user: rawptr) -> Pin_Verdict {
	return (^Lookup_Answer)(user).verdict
}

@(private = "file")
either_server :: proc(keys: []Serial_Key, a: ^Lookup_Answer) -> Tls_Config {
	c := server_cfg(keys)
	c.verify = .Pin_Or_Chain
	c.pin_lookup = answer
	c.pin_user = a
	return c
}

@(test)
blocked_in_either_mode_judges_chain_clients_only :: proc(t: ^testing.T) {
	a := Lookup_Answer{.Unknown}
	// The key is not pinned: the chain decides, and the block list applies.
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(BLK_CLIENT_CRT, BLK_CLIENT_KEY), either_server(list_of("0a1b"), &a)) {
		return
	}
	expect_refused(t, &b)
	testing.expect(t, tls_cert_blocked(&b.s))

	b2: Both
	defer both_destroy(&b2)
	if !both_init(t, &b2, client_cfg(BLK_TWO_CRT, BLK_TWO_KEY), either_server(list_of("0a1b"), &a)) {
		return
	}
	expect_done(t, &b2)
	testing.expect_value(t, tls_peer_proof(&b2.s), Peer_Proof.Chain)

	// The key is pinned: the serial on the list does not matter, and neither does a lost list.
	a.verdict = .Accepted
	b3: Both
	defer both_destroy(&b3)
	if !both_init(t, &b3, client_cfg(BLK_CLIENT_CRT, BLK_CLIENT_KEY), either_server(list_of("0a1b"), &a)) {
		return
	}
	tls_ctx_blocked_lost(&b3.sctx)
	expect_done(t, &b3)
	testing.expect_value(t, tls_peer_proof(&b3.s), Peer_Proof.Pin)

	// The pin lookup says no: refused at once, with no look at the list.
	a.verdict = .Refused
	b4: Both
	defer both_destroy(&b4)
	if !both_init(t, &b4, client_cfg(BLK_TWO_CRT, BLK_TWO_KEY), either_server(list_of("0a1b"), &a)) {
		return
	}
	expect_refused(t, &b4)
	testing.expect(t, !tls_cert_blocked(&b4.s))

	// A lost list refuses a client that the chain would let in.
	a.verdict = .Unknown
	b5: Both
	defer both_destroy(&b5)
	if !both_init(t, &b5, client_cfg(BLK_TWO_CRT, BLK_TWO_KEY), either_server(list_of(), &a)) {
		return
	}
	tls_ctx_blocked_lost(&b5.sctx)
	text := expect_refused(t, &b5)
	testing.expect(t, strings.contains(text, "the block list from blocked-serials is not loaded"))
}

@(test)
blocked_is_not_used_when_a_pin_decides :: proc(t: ^testing.T) {
	// `.Pinned`: the block list is for a chain check, so a pinned context ignores it.
	cfg := Tls_Config{role = .Server, cert_pem = BLK_TWO_CRT, key_pem = BLK_TWO_KEY, min_version = .TLS_1_3, verify = .Pinned, pin_check = proc "contextless" (p: Peer_Key, u: rawptr) -> bool {
			return true
		}, block_list = true, blocked = list_of("0a1b")}
	ctx, err := tls_ctx_create(cfg)
	defer tls_ctx_destroy(&ctx)
	testing.expect_value(t, err, Error.None)
	testing.expect(t, ctx.block == nil)
}
