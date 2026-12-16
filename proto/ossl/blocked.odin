// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "core:slice"

// The block list of `.Chain` mode (`blocked-serials`): serial numbers of client
// certificates that the server refuses. A listed certificate fails like a
// revoked one (`tls_cert_revoked`), with its own text.
//
//	blocked_parse(text)            text of the file -> sorted list
//	tls_ctx_set_blocked(ctx, list) the list of a live context (a copy)
//	tls_ctx_blocked_lost(ctx)      the file is lost: refuse every certificate
//
// - The check judges the leaf (depth 0) only. The serial of a client can equal
//   the serial of its CA, because private CAs often count from 1.
// - Serials compare as numbers: 20 bytes, big-endian, leading zeros are
//   not part of the number. The text form ignores colons and case.
// - A lost list fails every certificate that a chain check accepts, until
//   `tls_ctx_set_blocked` gives a new list. A certificate whose serial cannot
//   be compared (negative, or longer than 20 bytes) fails too.
// - The context holds its own copy of the list, sorted. The check searches that
//   copy in the verify callback and allocates nothing.
//
// `tls_ctx_set_blocked` and `tls_ctx_blocked_lost` change the context the same
// way as `tls_ctx_set_crl`: call them from the thread that runs the handshakes
// of the context, between two handshake steps. The verify callback runs only
// inside a handshake step, so it never sees a change.

// The text of a block list file is at most this many bytes.
BLOCKED_TEXT_MAX :: 64 << 20

// A serial number as a number: 20 bytes, big-endian, zeros on the left.
Serial_Key :: [SERIAL_BYTES_MAX]u8

Blocked_Problem :: enum u8 {
	None,
	// The text is longer than `BLOCKED_TEXT_MAX`.
	Too_Big,
	// A byte that is not a hex digit, a colon or a space around the serial.
	Bad_Byte,
	// A line that has no hex digit.
	No_Digits,
	// The number needs more than 20 bytes.
	Too_Long,
}

blocked_problem_text :: proc "contextless" (p: Blocked_Problem) -> string {
	switch p {
	case .None:
		return ""
	case .Too_Big:
		return "the file is too big"
	case .Bad_Byte:
		return "it has a character that is not a hex digit"
	case .No_Digits:
		return "it has no hex digit"
	case .Too_Long:
		return "the serial is longer than 20 bytes"
	}
	return ""
}

// One serial per line, in hex. A colon between digits and the case of the digits
// do not count, and leading zeros are not part of the number. "#" starts a
// comment (the rest of the line). Empty lines and spaces or tabs around a serial
// are fine. An empty text is a valid, empty list.
//
// Returns the list sorted by number, with no duplicates (free it with `delete`).
// On a problem: no list, the 1-based `line`, and the `problem`.
blocked_parse :: proc(text: []u8, allocator := context.allocator) -> (keys: []Serial_Key, line: int, problem: Blocked_Problem) {
	if len(text) > BLOCKED_TEXT_MAX {
		return nil, 0, .Too_Big
	}
	list := make([dynamic]Serial_Key, allocator)
	rest := text
	for len(rest) > 0 {
		line += 1
		end := 0
		for end < len(rest) && rest[end] != '\n' {
			end += 1
		}
		row := rest[:end]
		rest = rest[min(end + 1, len(rest)):]
		key, has, p := parse_serial_line(row)
		if p != .None {
			delete(list)
			return nil, line, p
		}
		if has {
			append(&list, key)
		}
	}
	slice.sort_by(list[:], serial_less)
	// Remove the duplicates.
	n := 0
	for i in 0 ..< len(list) {
		if n == 0 || list[n - 1] != list[i] {
			list[n] = list[i]
			n += 1
		}
	}
	resize(&list, n)
	return list[:], 0, .None
}

@(private)
serial_less :: proc(a, b: Serial_Key) -> bool {
	return serial_compare(a, b) < 0
}

@(private)
serial_compare :: proc "contextless" (a, b: Serial_Key) -> int {
	for i in 0 ..< SERIAL_BYTES_MAX {
		if a[i] != b[i] {
			return -1 if a[i] < b[i] else 1
		}
	}
	return 0
}

// The serial of one line. `has` is false for an empty line or a comment.
@(private)
parse_serial_line :: proc(row: []u8) -> (key: Serial_Key, has: bool, problem: Blocked_Problem) {
	row := row
	for c, i in row {
		if c == '#' {
			row = row[:i]
			break
		}
	}
	for len(row) > 0 && is_blank(row[len(row) - 1]) {
		row = row[:len(row) - 1]
	}
	for len(row) > 0 && is_blank(row[0]) {
		row = row[1:]
	}
	if len(row) == 0 {
		return {}, false, .None
	}
	// The digits without the leading zeros, as numbers 0 to 15.
	digits: [2 * SERIAL_BYTES_MAX]u8
	n, seen := 0, 0
	for c in row {
		if c == ':' {
			continue
		}
		v: u8
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		case:
			return {}, false, .Bad_Byte
		}
		seen += 1
		if n == 0 && v == 0 {
			continue
		}
		if n == len(digits) {
			return {}, false, .Too_Long
		}
		digits[n] = v
		n += 1
	}
	if seen == 0 {
		return {}, false, .No_Digits
	}
	// The last digit is the low half of the last byte.
	for k in 0 ..< n {
		d := digits[n - 1 - k]
		at := SERIAL_BYTES_MAX - 1 - k / 2
		if k % 2 == 0 {
			key[at] = d
		} else {
			key[at] |= d << 4
		}
	}
	return key, true, .None
}

@(private)
is_blank :: proc "contextless" (c: u8) -> bool {
	return c == ' ' || c == '\t' || c == '\r'
}

// True if `keys` are in strictly ascending order (so a search finds each).
@(private)
serials_sorted :: proc "contextless" (keys: []Serial_Key) -> bool {
	for i in 1 ..< len(keys) {
		if serial_compare(keys[i - 1], keys[i]) >= 0 {
			return false
		}
	}
	return true
}

// What a context with a block list holds.
@(private)
Block_Hook :: struct {
	keys: []Serial_Key, // sorted, no duplicates; owned (allocated with the allocator of the context)
	lost: bool, // the list is lost: refuse everything
}

@(private)
block_find :: proc "contextless" (keys: []Serial_Key, key: Serial_Key) -> bool {
	lo, hi := 0, len(keys)
	for lo < hi {
		mid := lo + (hi - lo) / 2
		switch serial_compare(keys[mid], key) {
		case 0:
			return true
		case -1:
			lo = mid + 1
		case:
			hi = mid
		}
	}
	return false
}

// The serial number of a certificate as a number. False for a negative serial
// and for one longer than 20 bytes.
@(private)
serial_key_of :: proc "contextless" (x: X509) -> (key: Serial_Key, ok: bool) {
	s := X509_get0_serialNumber(x)
	if s == nil || ASN1_STRING_type(s) != 2 { // V_ASN1_INTEGER; 0x102 is a negative one
		return {}, false
	}
	data := ASN1_STRING_get0_data(s)
	l := int(ASN1_STRING_length(s))
	if data == nil || l < 0 {
		return {}, false
	}
	start := 0
	for start < l && data[start] == 0 {
		start += 1
	}
	m := l - start
	if m > SERIAL_BYTES_MAX {
		return {}, false
	}
	for i in 0 ..< m {
		key[SERIAL_BYTES_MAX - m + i] = data[start + i]
	}
	return key, true
}

// The check of the leaf against the block list. Records why in `verify_note`.
@(private)
block_check :: proc "contextless" (store_ctx: X509_STORE_CTX, b: ^Block_Hook) -> bool {
	x := X509_STORE_CTX_get0_cert(store_ctx) // borrowed: the leaf
	if x == nil {
		verify_note = {
			set  = true,
			err  = X509_V_ERR_CERT_REJECTED,
			rule = .Block_Serial,
		}
		X509_STORE_CTX_set_error(store_ctx, X509_V_ERR_CERT_REJECTED)
		return false
	}
	key, ok := serial_key_of(x)
	if !ok {
		verify_note = {
			set  = true,
			err  = X509_V_ERR_CERT_REJECTED,
			rule = .Block_Serial,
		}
		fill_note_cert(&verify_note, x)
		X509_STORE_CTX_set_error(store_ctx, X509_V_ERR_CERT_REJECTED)
		return false
	}
	if block_find(b.keys, key) {
		verify_note = {
			set     = true,
			err     = X509_V_ERR_CERT_REVOKED,
			blocked = true,
		}
		fill_note_cert(&verify_note, x)
		X509_STORE_CTX_set_error(store_ctx, X509_V_ERR_CERT_REVOKED)
		return false
	}
	return true
}

// The chain check of a context in `.Chain` mode, and of the chain part of
// `.Pin_Or_Chain`:
// 1. Refuse all if the block list is lost.
// 2. The library's check, with the CRLs and `revoked_check` of `crl`.
// 3. The leaf against the block list.
@(private)
chain_verify :: proc "contextless" (store_ctx: X509_STORE_CTX, crl: ^Crl_Hook, block: ^Block_Hook) -> cint {
	if block != nil && block.lost {
		verify_note = {
			set        = true,
			block_lost = true,
			err        = X509_V_ERR_UNABLE_TO_GET_CRL,
		}
		X509_STORE_CTX_set_error(store_ctx, X509_V_ERR_UNABLE_TO_GET_CRL)
		return 0
	}
	if crl != nil {
		if crl_cert_verify(store_ctx, crl) != 1 {
			return 0
		}
	} else if X509_verify_cert(store_ctx) <= 0 {
		return 0
	}
	if block != nil && !block_check(store_ctx, block) {
		return 0
	}
	return 1
}

// Gives the context a copy of `keys` (sorted by number, no duplicates, as
// `blocked_parse` gives them) and clears the lost state. `revision` goes to
// `ctx.block_revision` (the caller's counter of which list the context has).
// Nothing changes on failure.
tls_ctx_set_blocked :: proc(ctx: ^Tls_Ctx, keys: []Serial_Key, revision: u64) -> Error {
	if ctx.ctx == nil || ctx.block == nil || !serials_sorted(keys) {
		return .Bad_Argument
	}
	a, _ := ctx.allocator.?
	copy_of, err := make([]Serial_Key, len(keys), a)
	if err != nil {
		return .Alloc
	}
	copy(copy_of, keys)
	delete(ctx.block.keys, a)
	ctx.block.keys = copy_of
	ctx.block.lost = false
	ctx.block_revision = revision
	return .None
}

// The list of the context is lost (the file cannot be read): every certificate
// that a chain check accepts is refused until `tls_ctx_set_blocked` succeeds.
tls_ctx_blocked_lost :: proc(ctx: ^Tls_Ctx) {
	if ctx.block != nil {
		ctx.block.lost = true
	}
}

tls_ctx_is_blocked_lost :: proc(ctx: ^Tls_Ctx) -> bool {
	return ctx.block != nil && ctx.block.lost
}

// True if the handshake failed because the certificate is on the block list.
// It also counts as revoked (`tls_cert_revoked`).
tls_cert_blocked :: proc(s: ^Tls_Session) -> bool {
	return s.blocked
}
