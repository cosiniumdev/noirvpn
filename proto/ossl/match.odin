// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

// The `client-cert-match` rules: fields of the certificate of a client that a
// chain check accepted (the leaf, depth 0). A rule names a field, a type and a
// value:
//
//	cn         the last common name of the subject
//	ou, o      each organizational unit, each organization of the subject
//	san-dns    each DNS name of the subject alternative name
//	san-email  each email address of the subject alternative name
//	san-upn    each Microsoft user principal name (an otherName of the SAN)
//	san-uri    each URI of the subject alternative name
//
// - Rules of one field are alternatives: one value of the certificate must pass
//   one of them. Each field that has a rule must pass.
// - ASCII letters compare without case. No other byte is changed.
// - Type `.Exact`: the value is equal to the text.
// - Type `.Domain`: the value is equal to the text, or the text ends with the
//   value and the byte before it is "." or "@". The caller removes a leading "."
//   or "@" of the value before it gives it to this package.
// - A value with a NUL byte, or one that the library cannot read, never matches.
//
// The check is part of `leaf_check`. It runs only for a certificate that a chain
// check accepted: a certificate that a pin accepted skips it. Our code does not
// allocate in the check. The C library allocates the converted copy of a name
// and the list of alternative names, and our code frees both.

MATCH_RULES_MAX :: 32
MATCH_VALUE_MAX :: 255

Match_Field :: enum u8 {
	Cn,
	Ou,
	O,
	San_Dns,
	San_Email,
	San_Upn,
	San_Uri,
}

Match_Type :: enum u8 {
	Exact,
	Domain,
}

Match_Rule :: struct {
	field: Match_Field,
	type:  Match_Type,
	value: string,
}

// The name of a field as `client-cert-match` writes it.
match_field_name :: proc "contextless" (f: Match_Field) -> string {
	switch f {
	case .Cn:
		return "cn"
	case .Ou:
		return "ou"
	case .O:
		return "o"
	case .San_Dns:
		return "san-dns"
	case .San_Email:
		return "san-email"
	case .San_Upn:
		return "san-upn"
	case .San_Uri:
		return "san-uri"
	}
	return "?"
}

// True if a rule of this field may have the type `.Domain`.
match_field_has_domain :: proc "contextless" (f: Match_Field) -> bool {
	switch f {
	case .Cn, .San_Dns, .San_Email, .San_Upn:
		return true
	case .Ou, .O, .San_Uri:
		return false
	}
	return false
}

// A rule in the form the check uses.
@(private)
Match_Hook_Rule :: struct {
	field: Match_Field,
	type:  Match_Type,
	n:     u8, // bytes of `value`
	value: [MATCH_VALUE_MAX]u8,
}

@(private)
OID_UPN :: "1.3.6.1.4.1.311.20.2.3"

// The first part of an ASN1_TYPE (asn1.h): the type number, then a union of
// pointers. Both libraries have this layout.
@(private)
Asn1_Type_View :: struct {
	type:  cint,
	value: rawptr,
}

// The state of the check of one field.
@(private)
Matcher :: struct {
	h:        ^Leaf_Hook,
	field:    Match_Field,
	hit:      bool,
	seen:     int, // values that could be read
	text:     [RULE_TEXT_MAX]u8, // the values that were read, for the log
	text_len: int,
}

@(private)
match_hook_fill :: proc(h: ^Leaf_Hook, rules: []Match_Rule) -> Error {
	if len(rules) > MATCH_RULES_MAX {
		return .Bad_Argument
	}
	for r, i in rules {
		if r.value == "" || len(r.value) > MATCH_VALUE_MAX {
			return .Bad_Argument
		}
		for c in transmute([]u8)r.value {
			if c == 0 {
				return .Bad_Argument
			}
		}
		if r.type == .Domain && !match_field_has_domain(r.field) {
			return .Bad_Argument
		}
		e := &h.match[i]
		e.field, e.type, e.n = r.field, r.type, u8(len(r.value))
		copy(e.value[:], r.value)
		h.match_fields += {r.field}
	}
	h.match_count = len(rules)
	return .None
}

// The same ASCII text, with letters compared without case.
@(private)
ascii_equal :: proc "contextless" (a, b: []u8) -> bool {
	if len(a) != len(b) {
		return false
	}
	for i in 0 ..< len(a) {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

@(private)
rule_matches :: proc "contextless" (r: ^Match_Hook_Rule, text: []u8) -> bool {
	want := r.value[:r.n]
	switch r.type {
	case .Exact:
		return ascii_equal(text, want)
	case .Domain:
		switch {
		case len(text) == len(want):
			return ascii_equal(text, want)
		case len(text) > len(want):
			cut := len(text) - len(want)
			before := text[cut - 1]
			return (before == '.' || before == '@') && ascii_equal(text[cut:], want)
		}
	}
	return false
}

// One value of the field. A NUL byte in it means it cannot match, and the value
// is not read.
@(private)
match_feed :: proc "contextless" (m: ^Matcher, value: []u8) {
	for c in value {
		if c == 0 {
			return
		}
	}
	m.seen += 1
	if m.text_len < RULE_TEXT_MAX {
		if m.seen > 1 {
			sep := ", "
			n := min(len(sep), RULE_TEXT_MAX - m.text_len)
			copy(m.text[m.text_len:][:n], sep[:n])
			m.text_len += n
		}
		n := min(len(value), RULE_TEXT_MAX - m.text_len)
		copy(m.text[m.text_len:][:n], value[:n])
		m.text_len += n
	}
	if m.hit {
		return
	}
	for i in 0 ..< m.h.match_count {
		r := &m.h.match[i]
		if r.field == m.field && rule_matches(r, value) {
			m.hit = true
			return
		}
	}
}

// The index of the last entry of the subject with this attribute, or -1.
@(private)
last_name_index :: proc "contextless" (name: X509_NAME, nid: cint) -> cint {
	last: cint = -1
	for {
		i := X509_NAME_get_index_by_NID(name, nid, last)
		if i < 0 {
			break
		}
		last = i
	}
	return last
}

// Feeds the UTF-8 form of a string of the library. A string that cannot be
// converted counts as a value that cannot be read.
@(private)
feed_string :: proc "contextless" (m: ^Matcher, str: ASN1_STRING) {
	if str == nil {
		return
	}
	utf8: [^]u8
	l := int(ASN1_STRING_to_UTF8(&utf8, str))
	if l < 0 || utf8 == nil {
		ERR_clear_error()
		return
	}
	defer CRYPTO_free(utf8, nil, 0)
	match_feed(m, utf8[:l])
}

@(private)
feed_entry :: proc "contextless" (m: ^Matcher, name: X509_NAME, i: cint) {
	entry := X509_NAME_get_entry(name, i) // borrowed
	if entry == nil {
		return
	}
	feed_string(m, X509_NAME_ENTRY_get_data(entry)) // borrowed
}

@(private)
feed_subject :: proc "contextless" (m: ^Matcher, x: X509, nid: cint, last_only: bool) {
	name := X509_get_subject_name(x) // borrowed from `x`
	if name == nil {
		return
	}
	if last_only {
		if i := last_name_index(name, nid); i >= 0 {
			feed_entry(m, name, i)
		}
		return
	}
	pos: cint = -1
	for {
		i := X509_NAME_get_index_by_NID(name, nid, pos)
		if i < 0 {
			break
		}
		pos = i
		feed_entry(m, name, i)
	}
}

// Feeds the names of one type of the subject alternative name. `.San_Upn` reads
// the otherName entries that have the user principal name OID and a UTF8String.
@(private)
feed_san :: proc "contextless" (m: ^Matcher, x: X509) {
	names := STACK(X509_get_ext_d2i(x, NID_SUBJECT_ALT_NAME, nil, nil))
	if names == nil {
		return
	}
	defer GENERAL_NAMES_free(names)
	want: cint
	switch m.field {
	case .San_Dns:
		want = GEN_DNS
	case .San_Email:
		want = GEN_EMAIL
	case .San_Uri:
		want = GEN_URI
	case .San_Upn:
		want = GEN_OTHERNAME
	case .Cn, .Ou, .O:
		return
	}
	for i in 0 ..< chain_len(names) {
		gen := GENERAL_NAME(chain_get(names, i)) // borrowed from the stack
		typ: cint = -1
		val := GENERAL_NAME_get0_value(gen, &typ)
		if typ != want || val == nil {
			continue
		}
		if want != GEN_OTHERNAME {
			// An IA5String: the bytes as they are.
			str := ASN1_STRING(val)
			n := int(ASN1_STRING_length(str))
			data := ASN1_STRING_get0_data(str)
			if n < 0 || (n > 0 && data == nil) {
				continue
			}
			match_feed(m, data[:n])
			continue
		}
		oid: ASN1_OBJECT
		any_val: rawptr
		if GENERAL_NAME_get0_otherName(gen, &oid, &any_val) != 1 || oid == nil || any_val == nil {
			continue
		}
		buf: [EKU_OID_MAX]u8
		r := int(OBJ_obj2txt(&buf[0], EKU_OID_MAX, oid, 1))
		if r <= 0 || r >= EKU_OID_MAX || string(buf[:r]) != OID_UPN {
			continue
		}
		v := (^Asn1_Type_View)(any_val)
		if v.type != V_ASN1_UTF8STRING || v.value == nil {
			continue
		}
		feed_string(m, ASN1_STRING(v.value))
	}
}

// Reads the values of the field of `m` from the certificate.
@(private)
match_field_values :: proc "contextless" (x: X509, m: ^Matcher) {
	switch m.field {
	case .Cn:
		feed_subject(m, x, NID_COMMON_NAME, true)
	case .Ou:
		feed_subject(m, x, NID_ORG_UNIT, false)
	case .O:
		feed_subject(m, x, NID_ORGANIZATION, false)
	case .San_Dns, .San_Email, .San_Upn, .San_Uri:
		feed_san(m, x)
	}
}

// Judges the rules on the certificate. The first field that fails, in the order
// of `Match_Field`, is in `v`.
@(private)
check_match :: proc "contextless" (x: X509, h: ^Leaf_Hook, v: ^Leaf_Verdict) -> bool {
	if h.match_count == 0 {
		return true
	}
	for field in Match_Field {
		if field not_in h.match_fields {
			continue
		}
		m := Matcher {
			h     = h,
			field = field,
		}
		match_field_values(x, &m)
		if m.hit {
			continue
		}
		v.fail = .Match_Mismatch if m.seen > 0 else .Match_Missing
		v.field = field
		set_text(v, m.text[:m.text_len])
		return false
	}
	return true
}
