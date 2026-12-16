// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "core:encoding/base64"
import "core:strings"
import "core:testing"

// Tests of the `client-cert-match` rules (match.odin). The certificates are in
// testdata (see gen.sh, `match`), all signed by match_ca.

@(private = "file")
MATCH_CA := #load("testdata/match_ca.crt.pem")
@(private = "file")
ANN_CRT := #load("testdata/match_ann.crt.pem")
@(private = "file")
ANN_KEY := #load("testdata/match_ann.key.pem")
@(private = "file")
BAD_CRT := #load("testdata/match_bad.crt.pem")
@(private = "file")
BAD_KEY := #load("testdata/match_bad.key.pem")
@(private = "file")
TWO_CRT := #load("testdata/match_two.crt.pem")
@(private = "file")
NOSAN_CRT := #load("testdata/match_nosan.crt.pem")
@(private = "file")
NOSAN_KEY := #load("testdata/match_nosan.key.pem")
@(private = "file")
ODD_CRT := #load("testdata/match_odd.crt.pem")
@(private = "file")
PATCH_CRT := #load("testdata/match_patch.crt.pem")

// ----------------------------------------------------------- the judge itself

@(private = "file")
rule :: proc(f: Match_Field, ty: Match_Type, v: string) -> Match_Rule {
	return Match_Rule{f, ty, v}
}

// A PEM with every `from` in its DER replaced by `to` (same length). The
// signature does not hold after that: only for parsing.
@(private = "file")
patched_all :: proc(pem: []u8, from, to: string) -> []u8 {
	text := string(pem)
	a := strings.index(text, "-----BEGIN CERTIFICATE-----\n") + len("-----BEGIN CERTIFICATE-----\n")
	b := strings.index(text, "-----END CERTIFICATE-----")
	body, _ := strings.remove_all(text[a:b], "\n", context.temp_allocator)
	der, err := base64.decode(body, allocator = context.temp_allocator)
	assert(err == nil)
	assert(len(from) == len(to))
	hits := 0
	for i in 0 ..= len(der) - len(from) {
		if string(der[i:i + len(from)]) == from {
			copy(der[i:], transmute([]u8)to)
			hits += 1
		}
	}
	assert(hits > 0)
	enc, _ := base64.encode(der, allocator = context.temp_allocator)
	sb := strings.builder_make(context.temp_allocator)
	strings.write_string(&sb, "-----BEGIN CERTIFICATE-----\n")
	for i := 0; i < len(enc); i += 64 {
		strings.write_string(&sb, enc[i:min(i + 64, len(enc))])
		strings.write_string(&sb, "\n")
	}
	strings.write_string(&sb, "-----END CERTIFICATE-----\n")
	return transmute([]u8)strings.to_string(sb)
}

// Runs `leaf_check` on the first certificate of `pem`.
@(private = "file")
judge_rules :: proc(t: ^testing.T, pem: []u8, r: Leaf_Rules, chain_checked: bool, loc := #caller_location) -> (ok: bool, v: Leaf_Verdict) {
	h: Leaf_Hook
	if !testing.expect_value(t, leaf_hook_fill(&h, r), Error.None, loc = loc) {
		return false, {}
	}
	bio := pem_bio(pem)
	if !testing.expect(t, bio != nil, loc = loc) {
		return false, {}
	}
	defer BIO_free(bio)
	x := PEM_read_bio_X509(bio, nil, no_password, nil)
	if !testing.expect(t, x != nil, loc = loc) {
		return false, {}
	}
	defer X509_free(x)
	ok = leaf_check(x, &h, &v, chain_checked)
	return
}

@(private = "file")
expect_pass :: proc(t: ^testing.T, pem: []u8, rules: ..Match_Rule, loc := #caller_location) {
	ok, v := judge_rules(t, pem, {match = rules}, true, loc)
	testing.expectf(t, ok, "should pass; failed with %v for %v '%s'", v.fail, v.field, string(v.text[:v.text_len]), loc = loc)
}

@(private = "file")
expect_mismatch :: proc(t: ^testing.T, pem: []u8, field: Match_Field, rules: ..Match_Rule, loc := #caller_location) -> Leaf_Verdict {
	ok, v := judge_rules(t, pem, {match = rules}, true, loc)
	testing.expect(t, !ok, "should fail", loc = loc)
	testing.expect_value(t, v.fail, Rule_Fail.Match_Mismatch, loc = loc)
	testing.expect_value(t, v.field, field, loc = loc)
	return v
}

@(private = "file")
expect_missing :: proc(t: ^testing.T, pem: []u8, field: Match_Field, rules: ..Match_Rule, loc := #caller_location) {
	ok, v := judge_rules(t, pem, {match = rules}, true, loc)
	testing.expect(t, !ok, "should fail", loc = loc)
	testing.expect_value(t, v.fail, Rule_Fail.Match_Missing, loc = loc)
	testing.expect_value(t, v.field, field, loc = loc)
	testing.expect_value(t, v.text_len, 0, loc = loc)
}

@(test)
match_no_rules_is_not_active :: proc(t: ^testing.T) {
	testing.expect(t, !leaf_rules_active({}))
	testing.expect(t, leaf_rules_active({match = []Match_Rule{rule(.Cn, .Exact, "x")}}))
	// Always passes, and the certificate is not even read.
	expect_pass(t, ANN_CRT)
}

@(test)
match_exact_each_field :: proc(t: ^testing.T) {
	expect_pass(t, ANN_CRT, rule(.Cn, .Exact, "ann"))
	expect_pass(t, ANN_CRT, rule(.Ou, .Exact, "Sales"))
	expect_pass(t, ANN_CRT, rule(.Ou, .Exact, "Support"))
	expect_pass(t, ANN_CRT, rule(.O, .Exact, "Acme"))
	expect_pass(t, ANN_CRT, rule(.San_Dns, .Exact, "pc1.example.com"))
	expect_pass(t, ANN_CRT, rule(.San_Dns, .Exact, "vpn.example.org"))
	expect_pass(t, ANN_CRT, rule(.San_Email, .Exact, "ann@example.com"))
	expect_pass(t, ANN_CRT, rule(.San_Upn, .Exact, "ann@corp.example.com"))
	expect_pass(t, ANN_CRT, rule(.San_Uri, .Exact, "urn:vpn:staff"))
	// All fields at once.
	expect_pass(
		t,
		ANN_CRT,
		rule(.Cn, .Exact, "ann"),
		rule(.Ou, .Exact, "Support"),
		rule(.O, .Exact, "Acme"),
		rule(.San_Dns, .Exact, "vpn.example.org"),
		rule(.San_Email, .Exact, "ann@example.com"),
		rule(.San_Upn, .Exact, "ann@corp.example.com"),
		rule(.San_Uri, .Exact, "urn:vpn:staff"),
	)
}

@(test)
match_exact_ignores_ascii_case_only :: proc(t: ^testing.T) {
	expect_pass(t, ANN_CRT, rule(.Cn, .Exact, "ANN"))
	expect_pass(t, ANN_CRT, rule(.Ou, .Exact, "sALES"))
	expect_pass(t, ANN_CRT, rule(.San_Dns, .Exact, "PC1.Example.COM"))
	expect_pass(t, ANN_CRT, rule(.San_Uri, .Exact, "URN:VPN:STAFF"))
	// A byte that is not an ASCII letter is compared as it is.
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Exact, "ann\xc0"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Exact, "pc1.example.co\\"))
}

@(test)
match_exact_near_misses :: proc(t: ^testing.T) {
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Exact, "an"))
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Exact, "ann2"))
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Exact, "ann "))
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Exact, " ann"))
	expect_mismatch(t, ANN_CRT, .Ou, rule(.Ou, .Exact, "Sale"))
	expect_mismatch(t, ANN_CRT, .Ou, rule(.Ou, .Exact, "Sales,Support"))
	expect_mismatch(t, ANN_CRT, .O, rule(.O, .Exact, "Acme Inc"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Exact, "example.com"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Exact, "pc1.example.com."))
	expect_mismatch(t, ANN_CRT, .San_Email, rule(.San_Email, .Exact, "example.com"))
	expect_mismatch(t, ANN_CRT, .San_Email, rule(.San_Email, .Exact, "ann@example.org"))
	expect_mismatch(t, ANN_CRT, .San_Upn, rule(.San_Upn, .Exact, "corp.example.com"))
	expect_mismatch(t, ANN_CRT, .San_Uri, rule(.San_Uri, .Exact, "urn:vpn"))
	// A name of one SAN type is not found in another.
	expect_mismatch(t, ANN_CRT, .San_Email, rule(.San_Email, .Exact, "pc1.example.com"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Exact, "ann@example.com"))
	expect_mismatch(t, ANN_CRT, .San_Upn, rule(.San_Upn, .Exact, "ann@example.com"))
	expect_mismatch(t, ANN_CRT, .San_Uri, rule(.San_Uri, .Exact, "pc1.example.com"))
	// The CN is not in the SAN, and the other way round.
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Exact, "ann"))
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Exact, "pc1.example.com"))
}

@(test)
match_domain :: proc(t: ^testing.T) {
	// Equal, or a suffix after a "." or an "@".
	expect_pass(t, ANN_CRT, rule(.San_Dns, .Domain, "pc1.example.com"))
	expect_pass(t, ANN_CRT, rule(.San_Dns, .Domain, "example.com"))
	expect_pass(t, ANN_CRT, rule(.San_Dns, .Domain, "EXAMPLE.com"))
	expect_pass(t, ANN_CRT, rule(.San_Dns, .Domain, "org"))
	expect_pass(t, ANN_CRT, rule(.San_Email, .Domain, "example.com"))
	expect_pass(t, ANN_CRT, rule(.San_Email, .Domain, "ann@example.com"))
	expect_pass(t, ANN_CRT, rule(.San_Upn, .Domain, "corp.example.com"))
	expect_pass(t, ANN_CRT, rule(.San_Upn, .Domain, "example.com"))
	expect_pass(t, ANN_CRT, rule(.Cn, .Domain, "ann"))

	// The byte before the suffix is not a "." or an "@".
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Domain, "xample.com"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Domain, "1.example.com"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Domain, "c1.example.com"))
	expect_mismatch(t, ANN_CRT, .San_Email, rule(.San_Email, .Domain, "xample.com"))
	expect_mismatch(t, ANN_CRT, .San_Upn, rule(.San_Upn, .Domain, "orp.example.com"))
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Domain, "nn"))
	// The value is longer than the text, or only a part of it is a suffix.
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Domain, "xxpc1.example.com"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Domain, ".pc1.example.com"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Domain, "example.net"))
	expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Domain, "example.com.evil.org"))
}

@(test)
match_domain_near_misses_of_a_bad_certificate :: proc(t: ^testing.T) {
	// badexample.com ends with "example.com" but is another domain.
	expect_mismatch(t, BAD_CRT, .Cn, rule(.Cn, .Domain, "example.com"))
	expect_mismatch(t, BAD_CRT, .San_Dns, rule(.San_Dns, .Domain, "example.com"))
	expect_mismatch(t, BAD_CRT, .San_Email, rule(.San_Email, .Domain, "example.com"))
	expect_mismatch(t, BAD_CRT, .San_Upn, rule(.San_Upn, .Domain, "example.com"))
	// The same names do pass with the right domain, and with exact.
	expect_pass(t, BAD_CRT, rule(.Cn, .Domain, "badexample.com"))
	expect_pass(t, BAD_CRT, rule(.San_Email, .Domain, "badexample.com"))
	expect_pass(t, BAD_CRT, rule(.San_Upn, .Domain, "badexample.com"))
	expect_pass(t, BAD_CRT, rule(.San_Dns, .Exact, "badexample.com"))
	// "example.com.evil.org" has the domain evil.org, not example.com.
	expect_pass(t, BAD_CRT, rule(.San_Dns, .Domain, "evil.org"))
	expect_pass(t, BAD_CRT, rule(.San_Dns, .Domain, "com.evil.org"))
	expect_mismatch(t, BAD_CRT, .San_Dns, rule(.San_Dns, .Exact, "example.com"))
	expect_mismatch(t, BAD_CRT, .San_Uri, rule(.San_Uri, .Exact, "urn:vpn:staff"))
	expect_pass(t, BAD_CRT, rule(.San_Uri, .Exact, "urn:vpn:staff2"))
}

@(test)
match_rules_of_one_field_are_alternatives :: proc(t: ^testing.T) {
	expect_pass(t, ANN_CRT, rule(.Cn, .Exact, "bob"), rule(.Cn, .Exact, "ann"))
	expect_pass(t, ANN_CRT, rule(.Cn, .Exact, "ann"), rule(.Cn, .Exact, "bob"))
	expect_pass(t, ANN_CRT, rule(.San_Dns, .Exact, "none.example.com"), rule(.San_Dns, .Domain, "example.org"))
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Exact, "bob"), rule(.Cn, .Exact, "eve"))
	// Every field that has a rule must pass.
	expect_pass(t, ANN_CRT, rule(.Cn, .Exact, "ann"), rule(.Ou, .Exact, "Sales"), rule(.Ou, .Exact, "Other"))
	expect_mismatch(t, ANN_CRT, .Ou, rule(.Cn, .Exact, "ann"), rule(.Ou, .Exact, "Other"))
	expect_mismatch(t, ANN_CRT, .Cn, rule(.Cn, .Exact, "bob"), rule(.Ou, .Exact, "Sales"))
	// The first field that fails, in the order of the fields, is reported.
	expect_mismatch(t, ANN_CRT, .Cn, rule(.San_Uri, .Exact, "x"), rule(.O, .Exact, "x"), rule(.Cn, .Exact, "x"))
	expect_mismatch(t, ANN_CRT, .O, rule(.San_Uri, .Exact, "x"), rule(.O, .Exact, "x"))
	// A rule for one field never passes a value of another.
	expect_mismatch(t, ANN_CRT, .Ou, rule(.Ou, .Exact, "Acme"))
	expect_mismatch(t, ANN_CRT, .O, rule(.O, .Exact, "Sales"))
}

@(test)
match_all_32_rules_work :: proc(t: ^testing.T) {
	rules := make([]Match_Rule, MATCH_RULES_MAX, context.temp_allocator)
	for i in 0 ..< MATCH_RULES_MAX - 1 {
		rules[i] = rule(.Cn, .Exact, "nobody")
	}
	rules[MATCH_RULES_MAX - 1] = rule(.Cn, .Exact, "ann")
	ok, v := judge_rules(t, ANN_CRT, {match = rules}, true)
	testing.expectf(t, ok, "failed with %v", v.fail)
	// And the other 31 rules alone fail.
	ok, v = judge_rules(t, ANN_CRT, {match = rules[:MATCH_RULES_MAX - 1]}, true)
	testing.expect(t, !ok)
}

@(test)
match_multi_valued_fields :: proc(t: ^testing.T) {
	// OU: one value of the subject is enough.
	expect_pass(t, TWO_CRT, rule(.Ou, .Exact, "Sales"))
	expect_pass(t, TWO_CRT, rule(.Ou, .Exact, "Support"))
	v := expect_mismatch(t, TWO_CRT, .Ou, rule(.Ou, .Exact, "Other"))
	testing.expect_value(t, string(v.text[:v.text_len]), "Sales, Support")
	// The same for O.
	expect_pass(t, TWO_CRT, rule(.O, .Exact, "First"))
	expect_pass(t, TWO_CRT, rule(.O, .Exact, "Second"))
	v = expect_mismatch(t, TWO_CRT, .O, rule(.O, .Exact, "Third"))
	testing.expect_value(t, string(v.text[:v.text_len]), "First, Second")
	// CN: the last one only, as `verify-x509-name` reads it.
	expect_pass(t, TWO_CRT, rule(.Cn, .Exact, "last-cn"))
	v = expect_mismatch(t, TWO_CRT, .Cn, rule(.Cn, .Exact, "first-cn"))
	testing.expect_value(t, string(v.text[:v.text_len]), "last-cn")
	// The SAN of a DNS name with several values.
	v = expect_mismatch(t, ANN_CRT, .San_Dns, rule(.San_Dns, .Exact, "other.example.com"))
	testing.expect_value(t, string(v.text[:v.text_len]), "pc1.example.com, vpn.example.org")
}

@(test)
match_a_field_that_is_not_there :: proc(t: ^testing.T) {
	expect_missing(t, NOSAN_CRT, .San_Dns, rule(.San_Dns, .Exact, "x"))
	expect_missing(t, NOSAN_CRT, .San_Email, rule(.San_Email, .Domain, "example.com"))
	expect_missing(t, NOSAN_CRT, .San_Upn, rule(.San_Upn, .Exact, "x"))
	expect_missing(t, NOSAN_CRT, .San_Uri, rule(.San_Uri, .Exact, "x"))
	expect_missing(t, NOSAN_CRT, .Ou, rule(.Ou, .Exact, "x"))
	expect_missing(t, NOSAN_CRT, .O, rule(.O, .Exact, "x"))
	expect_pass(t, NOSAN_CRT, rule(.Cn, .Exact, "plain"))
	expect_missing(t, TWO_CRT, .San_Uri, rule(.San_Uri, .Exact, "x"))
	// A certificate with a SAN has no value of another type.
	expect_missing(t, BAD_CRT, .Ou, rule(.Ou, .Exact, "x"))
	expect_missing(t, BAD_CRT, .O, rule(.O, .Exact, "x"))
}

@(test)
match_upn_needs_the_oid_and_a_utf8_string :: proc(t: ^testing.T) {
	// match_odd has the UPN OID with an IA5String, and another OID with a
	// UTF8String: neither is a UPN.
	expect_missing(t, ODD_CRT, .San_Upn, rule(.San_Upn, .Exact, "ann@example.com"))
	expect_missing(t, ODD_CRT, .San_Upn, rule(.San_Upn, .Domain, "example.com"))
	expect_missing(t, ODD_CRT, .San_Email, rule(.San_Email, .Exact, "ann@example.com"))
	expect_missing(t, ODD_CRT, .San_Dns, rule(.San_Dns, .Exact, "ann@example.com"))
	expect_missing(t, ODD_CRT, .San_Uri, rule(.San_Uri, .Exact, "ann@example.com"))
	expect_pass(t, ODD_CRT, rule(.Cn, .Exact, "odd"))
}

@(test)
match_value_with_a_nul_byte_never_matches :: proc(t: ^testing.T) {
	pem := patched_all(PATCH_CRT, "AAAA", "x\x00yz")
	// CN "x<NUL>yz": no rule passes, not even a prefix before the NUL byte.
	expect_missing(t, pem, .Cn, rule(.Cn, .Exact, "x"))
	expect_missing(t, pem, .Cn, rule(.Cn, .Domain, "x"))
	expect_missing(t, pem, .Cn, rule(.Cn, .Exact, "yz"))
	// DNS: the first name has a NUL byte, the second does not. Only the second counts.
	expect_pass(t, pem, rule(.San_Dns, .Exact, "second.other.org"))
	expect_pass(t, pem, rule(.San_Dns, .Domain, "other.org"))
	v := expect_mismatch(t, pem, .San_Dns, rule(.San_Dns, .Domain, "example.com"))
	testing.expect_value(t, string(v.text[:v.text_len]), "second.other.org")
	v = expect_mismatch(t, pem, .San_Dns, rule(.San_Dns, .Exact, "x"))
	testing.expect_value(t, string(v.text[:v.text_len]), "second.other.org")
	// The other SAN types have one value each, and it has a NUL byte.
	expect_missing(t, pem, .San_Email, rule(.San_Email, .Domain, "example.com"))
	expect_missing(t, pem, .San_Email, rule(.San_Email, .Exact, "x"))
	expect_missing(t, pem, .San_Uri, rule(.San_Uri, .Exact, "urn:x"))
	expect_missing(t, pem, .San_Upn, rule(.San_Upn, .Domain, "corp.example.com"))
	expect_missing(t, pem, .San_Upn, rule(.San_Upn, .Exact, "x"))
}

@(test)
match_value_with_control_bytes :: proc(t: ^testing.T) {
	pem := patched_all(PATCH_CRT, "AAAA", "\x01\x0a\x7f\x1b")
	// The bytes compare as they are...
	expect_pass(t, pem, rule(.Cn, .Exact, "\x01\x0a\x7f\x1b"))
	expect_pass(t, pem, rule(.San_Dns, .Domain, "example.com"))
	// ...and the text for the log has none of them.
	v := expect_mismatch(t, pem, .Cn, rule(.Cn, .Exact, "other"))
	testing.expect_value(t, string(v.text[:v.text_len]), "????")
	v = expect_mismatch(t, pem, .San_Dns, rule(.San_Dns, .Exact, "other"))
	testing.expect_value(t, string(v.text[:v.text_len]), "????.example.com, second.other.org")
	v = expect_mismatch(t, pem, .San_Email, rule(.San_Email, .Exact, "other"))
	testing.expect_value(t, string(v.text[:v.text_len]), "????@example.com")
	for field in ([]Match_Field{.Cn, .San_Dns, .San_Email, .San_Uri, .San_Upn}) {
		v = expect_mismatch(t, pem, field, rule(field, .Exact, "other"))
		for c in v.text[:v.text_len] {
			testing.expectf(t, c >= 0x20 && c != 0x7f, "control byte %x in the text of %v", c, field)
		}
	}
}

@(test)
match_only_after_the_chain_check :: proc(t: ^testing.T) {
	r := Leaf_Rules {
		match = []Match_Rule{rule(.Cn, .Exact, "nobody")},
	}
	ok, v := judge_rules(t, ANN_CRT, r, true)
	testing.expect(t, !ok)
	// A certificate that a pin accepted skips the rules.
	ok, _ = judge_rules(t, ANN_CRT, r, false)
	testing.expect(t, ok)
	// The old rules still judge it.
	r.name_kind = .Name
	r.name = "nobody"
	ok, v = judge_rules(t, ANN_CRT, r, false)
	testing.expect(t, !ok)
	testing.expect_value(t, v.fail, Rule_Fail.Name_Mismatch)
	// They come before the match rules.
	ok, v = judge_rules(t, ANN_CRT, r, true)
	testing.expect(t, !ok)
	testing.expect_value(t, v.fail, Rule_Fail.Name_Mismatch)
	r.name = "ann"
	ok, v = judge_rules(t, ANN_CRT, r, true)
	testing.expect(t, !ok)
	testing.expect_value(t, v.fail, Rule_Fail.Match_Mismatch)
}

@(test)
match_rules_are_checked_when_they_are_given :: proc(t: ^testing.T) {
	h: Leaf_Hook
	fill :: proc(h: ^Leaf_Hook, rules: []Match_Rule) -> Error {
		h^ = {}
		return leaf_hook_fill(h, Leaf_Rules{match = rules})
	}
	testing.expect_value(t, fill(&h, []Match_Rule{rule(.Cn, .Exact, "x")}), Error.None)
	testing.expect_value(t, h.match_count, 1)
	testing.expect_value(t, h.match_fields, bit_set[Match_Field;u8]{.Cn})

	testing.expect_value(t, fill(&h, []Match_Rule{rule(.Cn, .Exact, "")}), Error.Bad_Argument)
	testing.expect_value(t, fill(&h, []Match_Rule{rule(.Cn, .Exact, "a\x00b")}), Error.Bad_Argument)
	testing.expect_value(t, fill(&h, []Match_Rule{rule(.Cn, .Exact, "\x00")}), Error.Bad_Argument)
	long := strings.repeat("a", MATCH_VALUE_MAX, context.temp_allocator)
	testing.expect_value(t, fill(&h, []Match_Rule{rule(.Cn, .Exact, long)}), Error.None)
	testing.expect_value(t, int(h.match[0].n), MATCH_VALUE_MAX)
	too_long := strings.repeat("a", MATCH_VALUE_MAX + 1, context.temp_allocator)
	testing.expect_value(t, fill(&h, []Match_Rule{rule(.Cn, .Exact, too_long)}), Error.Bad_Argument)

	// The type domain is for cn and the three SAN names with a domain.
	for f in Match_Field {
		want := Error.None if match_field_has_domain(f) else Error.Bad_Argument
		testing.expect_value(t, fill(&h, []Match_Rule{rule(f, .Domain, "x")}), want)
		testing.expect_value(t, fill(&h, []Match_Rule{rule(f, .Exact, "x")}), Error.None)
	}
	testing.expect(t, match_field_has_domain(.Cn))
	testing.expect(t, match_field_has_domain(.San_Dns))
	testing.expect(t, match_field_has_domain(.San_Email))
	testing.expect(t, match_field_has_domain(.San_Upn))
	testing.expect(t, !match_field_has_domain(.Ou))
	testing.expect(t, !match_field_has_domain(.O))
	testing.expect(t, !match_field_has_domain(.San_Uri))

	// At most 32 rules.
	many := make([]Match_Rule, MATCH_RULES_MAX + 1, context.temp_allocator)
	for &r in many {
		r = rule(.Ou, .Exact, "x")
	}
	testing.expect_value(t, fill(&h, many[:MATCH_RULES_MAX]), Error.None)
	testing.expect_value(t, fill(&h, many), Error.Bad_Argument)
}

@(test)
match_field_names :: proc(t: ^testing.T) {
	want := [Match_Field]string {
		.Cn        = "cn",
		.Ou        = "ou",
		.O         = "o",
		.San_Dns   = "san-dns",
		.San_Email = "san-email",
		.San_Upn   = "san-upn",
		.San_Uri   = "san-uri",
	}
	for f in Match_Field {
		testing.expect_value(t, match_field_name(f), want[f])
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

// The server refuses the client because of a rule. Returns the text.
@(private = "file")
expect_rule_refused :: proc(t: ^testing.T, b: ^Both, loc := #caller_location) -> string {
	_, ss := tls_loopback(&b.c, &b.s)
	testing.expect_value(t, ss, Handshake_Status.Failed, loc = loc)
	testing.expect(t, tls_cert_rule_failed(&b.s), "a rule fails the handshake", loc = loc)
	testing.expect(t, !tls_cert_revoked(&b.s), loc = loc)
	testing.expect(t, !tls_crl_failed(&b.s), loc = loc)
	return tls_last_error(&b.s)
}

@(private = "file")
client_cfg :: proc(crt, key: []u8) -> Tls_Config {
	return Tls_Config{role = .Client, cert_pem = crt, key_pem = key, min_version = .TLS_1_3, verify = .Chain, ca_pem = MATCH_CA}
}

// The server certificate is one of the same CA. `rules` judge the client.
@(private = "file")
server_cfg :: proc(rules: Leaf_Rules) -> Tls_Config {
	return Tls_Config{role = .Server, cert_pem = NOSAN_CRT, key_pem = NOSAN_KEY, min_version = .TLS_1_3, verify = .Chain, ca_pem = MATCH_CA, rules = rules}
}

@(private = "file")
rules_of :: proc(rules: ..Match_Rule) -> Leaf_Rules {
	own := make([]Match_Rule, len(rules), context.temp_allocator)
	copy(own, rules)
	return Leaf_Rules{match = own}
}

@(test)
match_chain_mode_accepts_and_refuses :: proc(t: ^testing.T) {
	pass := rules_of(rule(.Cn, .Exact, "ann"), rule(.San_Dns, .Domain, "example.com"), rule(.Ou, .Exact, "Support"))
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(ANN_CRT, ANN_KEY), server_cfg(pass)) {
		return
	}
	expect_done(t, &b)
	testing.expect_value(t, tls_peer_proof(&b.s), Peer_Proof.Chain)

	// The same rules refuse the near miss.
	b2: Both
	defer both_destroy(&b2)
	if !both_init(t, &b2, client_cfg(BAD_CRT, BAD_KEY), server_cfg(rules_of(rule(.San_Dns, .Domain, "example.com")))) {
		return
	}
	text := expect_rule_refused(t, &b2)
	testing.expectf(t, strings.has_prefix(text, "certificate verify failed: the san-dns 'badexample.com, example.com.evil.org' does not match client-cert-match ("), "text: %s", text)
	testing.expectf(t, strings.contains(text, "CN badexample.com") && strings.contains(text, "depth 0"), "text: %s", text)
}

@(test)
match_chain_mode_text_names_the_field :: proc(t: ^testing.T) {
	cases := [?]struct {
		client: []u8,
		key:    []u8,
		rule:   Match_Rule,
		text:   string,
	} {
		{ANN_CRT, ANN_KEY, rule(.Cn, .Exact, "bob"), "the cn 'ann' does not match client-cert-match"},
		{ANN_CRT, ANN_KEY, rule(.Ou, .Exact, "bob"), "the ou 'Sales, Support' does not match client-cert-match"},
		{ANN_CRT, ANN_KEY, rule(.O, .Exact, "bob"), "the o 'Acme' does not match client-cert-match"},
		{ANN_CRT, ANN_KEY, rule(.San_Email, .Exact, "bob"), "the san-email 'ann@example.com' does not match client-cert-match"},
		{ANN_CRT, ANN_KEY, rule(.San_Upn, .Exact, "bob"), "the san-upn 'ann@corp.example.com' does not match client-cert-match"},
		{ANN_CRT, ANN_KEY, rule(.San_Uri, .Exact, "bob"), "the san-uri 'urn:vpn:staff' does not match client-cert-match"},
		{BAD_CRT, BAD_KEY, rule(.Ou, .Exact, "bob"), "the certificate has no ou value that client-cert-match can read"},
		{BAD_CRT, BAD_KEY, rule(.San_Uri, .Exact, "urn:vpn:staff"), "the san-uri 'urn:vpn:staff2' does not match client-cert-match"},
	}
	for c in cases {
		b: Both
		defer both_destroy(&b)
		if !both_init(t, &b, client_cfg(c.client, c.key), server_cfg(rules_of(c.rule))) {
			return
		}
		text := expect_rule_refused(t, &b)
		testing.expectf(t, strings.contains(text, c.text), "want '%s' in: %s", c.text, text)
	}
}

@(test)
match_text_of_a_handshake_has_printable_bytes_only :: proc(t: ^testing.T) {
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(ANN_CRT, ANN_KEY), server_cfg(rules_of(rule(.Ou, .Exact, "bob")))) {
		return
	}
	text := expect_rule_refused(t, &b)
	for c in transmute([]u8)text {
		testing.expectf(t, c >= 0x20 && c != 0x7f, "control byte %x in: %s", c, text)
	}
}

@(test)
match_runs_at_every_handshake_of_a_context :: proc(t: ^testing.T) {
	// A new session of the same context is a renegotiation or a new connection.
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(ANN_CRT, ANN_KEY), server_cfg(rules_of(rule(.Cn, .Exact, "ann")))) {
		return
	}
	expect_done(t, &b)
	// Same server context, a client that does not match.
	tls_session_destroy(&b.c)
	tls_session_destroy(&b.s)
	tls_ctx_destroy(&b.cctx)
	err: Error
	b.cctx, err = tls_ctx_create(client_cfg(BAD_CRT, BAD_KEY))
	if !testing.expect_value(t, err, Error.None) || !both_sessions(t, &b) {
		return
	}
	expect_rule_refused(t, &b)
	// And again with the first client.
	tls_session_destroy(&b.c)
	tls_session_destroy(&b.s)
	tls_ctx_destroy(&b.cctx)
	b.cctx, err = tls_ctx_create(client_cfg(ANN_CRT, ANN_KEY))
	if !testing.expect_value(t, err, Error.None) || !both_sessions(t, &b) {
		return
	}
	expect_done(t, &b)
}

@(test)
match_with_the_old_rules_in_chain_mode :: proc(t: ^testing.T) {
	// Key usage, name and match: all of them must pass, the old ones first.
	r := Leaf_Rules {
		ku_required = true,
		name_kind   = .Name,
		name        = "ann",
		match       = []Match_Rule{rule(.San_Email, .Domain, "example.com")},
	}
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(ANN_CRT, ANN_KEY), server_cfg(r)) {
		return
	}
	expect_done(t, &b)

	r.name = "other"
	b2: Both
	defer both_destroy(&b2)
	if !both_init(t, &b2, client_cfg(ANN_CRT, ANN_KEY), server_cfg(r)) {
		return
	}
	text := expect_rule_refused(t, &b2)
	testing.expectf(t, strings.contains(text, "does not match verify-x509-name"), "text: %s", text)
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
either_cfg :: proc(rules: Leaf_Rules, a: ^Lookup_Answer) -> Tls_Config {
	c := server_cfg(rules)
	c.verify = .Pin_Or_Chain
	c.pin_lookup = answer
	c.pin_user = a
	return c
}

@(test)
match_either_mode_judges_chain_clients_only :: proc(t: ^testing.T) {
	a := Lookup_Answer{.Unknown}
	fail := rules_of(rule(.Cn, .Exact, "nobody"))

	// Not pinned: the chain let it in, so the rules judge it.
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, client_cfg(ANN_CRT, ANN_KEY), either_cfg(fail, &a)) {
		return
	}
	text := expect_rule_refused(t, &b)
	testing.expectf(t, strings.contains(text, "the cn 'ann' does not match client-cert-match"), "text: %s", text)

	b2: Both
	defer both_destroy(&b2)
	if !both_init(t, &b2, client_cfg(ANN_CRT, ANN_KEY), either_cfg(rules_of(rule(.Cn, .Exact, "ann")), &a)) {
		return
	}
	expect_done(t, &b2)
	testing.expect_value(t, tls_peer_proof(&b2.s), Peer_Proof.Chain)

	// Pinned: the pin is the permission, the rules are skipped.
	a.verdict = .Accepted
	b3: Both
	defer both_destroy(&b3)
	if !both_init(t, &b3, client_cfg(ANN_CRT, ANN_KEY), either_cfg(fail, &a)) {
		return
	}
	expect_done(t, &b3)
	testing.expect_value(t, tls_peer_proof(&b3.s), Peer_Proof.Pin)

	// The old rules still judge a pinned client.
	old := Leaf_Rules {
		name_kind = .Name,
		name      = "other",
		match     = []Match_Rule{rule(.Cn, .Exact, "ann")},
	}
	b4: Both
	defer both_destroy(&b4)
	if !both_init(t, &b4, client_cfg(ANN_CRT, ANN_KEY), either_cfg(old, &a)) {
		return
	}
	text = expect_rule_refused(t, &b4)
	testing.expectf(t, strings.contains(text, "does not match verify-x509-name"), "text: %s", text)

	// And they judge a client that came in by the chain, before the match rules.
	a.verdict = .Unknown
	b5: Both
	defer both_destroy(&b5)
	if !both_init(t, &b5, client_cfg(ANN_CRT, ANN_KEY), either_cfg(old, &a)) {
		return
	}
	text = expect_rule_refused(t, &b5)
	testing.expectf(t, strings.contains(text, "does not match verify-x509-name"), "text: %s", text)

	// A pin that the lookup refuses: refused at once, no fallback to the chain.
	a.verdict = .Refused
	b6: Both
	defer both_destroy(&b6)
	if !both_init(t, &b6, client_cfg(ANN_CRT, ANN_KEY), either_cfg(rules_of(rule(.Cn, .Exact, "ann")), &a)) {
		return
	}
	_, ss := tls_loopback(&b6.c, &b6.s)
	testing.expect_value(t, ss, Handshake_Status.Failed)
	testing.expect(t, !tls_cert_rule_failed(&b6.s))
}

@(private = "file")
accept_all :: proc "contextless" (peer: Peer_Key, user: rawptr) -> bool {
	return true
}

@(test)
match_pinned_mode_skips_the_rules :: proc(t: ^testing.T) {
	// `.Pinned` has no chain check: the match rules do not apply, the old ones do.
	cfg := proc(rules: Leaf_Rules) -> Tls_Config {
		return Tls_Config{role = .Server, cert_pem = NOSAN_CRT, key_pem = NOSAN_KEY, min_version = .TLS_1_3, verify = .Pinned, pin_check = accept_all, rules = rules}
	}
	ccfg := Tls_Config {
		role        = .Client,
		cert_pem    = ANN_CRT,
		key_pem     = ANN_KEY,
		min_version = .TLS_1_3,
		verify      = .Pinned,
		pin_check   = accept_all,
	}
	b: Both
	defer both_destroy(&b)
	if !both_init(t, &b, ccfg, cfg(rules_of(rule(.Cn, .Exact, "nobody")))) {
		return
	}
	expect_done(t, &b)
	testing.expect_value(t, tls_peer_proof(&b.s), Peer_Proof.Pin)

	b2: Both
	defer both_destroy(&b2)
	if !both_init(t, &b2, ccfg, cfg(Leaf_Rules{name_kind = .Name, name = "other", match = []Match_Rule{rule(.Cn, .Exact, "ann")}})) {
		return
	}
	text := expect_rule_refused(t, &b2)
	testing.expectf(t, strings.contains(text, "does not match verify-x509-name"), "text: %s", text)
}

@(test)
match_with_no_chain_check_gives_no_rules_hook :: proc(t: ^testing.T) {
	// `.None` does not look at the certificate.
	cfg := Tls_Config {
		role        = .Server,
		cert_pem    = NOSAN_CRT,
		key_pem     = NOSAN_KEY,
		min_version = .TLS_1_3,
		verify      = .None,
		rules       = rules_of(rule(.Cn, .Exact, "nobody")),
	}
	ctx, err := tls_ctx_create(cfg)
	defer tls_ctx_destroy(&ctx)
	testing.expect_value(t, err, Error.None)
	testing.expect(t, ctx.rules == nil)
}

@(test)
match_bad_rules_fail_the_context :: proc(t: ^testing.T) {
	bad := [?]Match_Rule{rule(.Ou, .Domain, "x")}
	_, err := tls_ctx_create(server_cfg(Leaf_Rules{match = bad[:]}))
	testing.expect_value(t, err, Error.Bad_Argument)
	empty := [?]Match_Rule{rule(.Cn, .Exact, "")}
	_, err = tls_ctx_create(server_cfg(Leaf_Rules{match = empty[:]}))
	testing.expect_value(t, err, Error.Bad_Argument)
}
