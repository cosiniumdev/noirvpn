// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "core:log"
import "core:strings"
import "core:testing"

// KBKDF of the provider against the same KDF built from one-shot HMAC-SHA-384
// over the PRF input `[i]_32 || Label || 00 || [L]_32`, for one and two blocks.
@(test)
kbkdf_matches_hmac_prf :: proc(t: ^testing.T) {
	key: [48]u8
	for i in 0 ..< len(key) {
		key[i] = u8(i + 1)
	}
	for label in ([]string{"noir fips data_key", "noir fips data_salt", "noir fips datakey upd"}) {
		for n in ([]int{4, 32, 48, 96}) {
			got: [KBKDF_OUT_MAX]u8
			want: [KBKDF_OUT_MAX]u8
			ok, ind := kbkdf_sha384(key[:], transmute([]u8)label, got[:n])
			testing.expectf(t, ok, "kbkdf %s %d", label, n)
			if fips_mode() {
				testing.expectf(t, ind == 1, "indicator %d", ind)
			}
			// Independent: HMAC over the PRF input written byte by byte.
			done := 0
			for i: u32 = 1; done < n; i += 1 {
				input := make([dynamic]u8, context.temp_allocator)
				append(&input, u8(i >> 24), u8(i >> 16), u8(i >> 8), u8(i))
				append(&input, label)
				append(&input, 0)
				bits := u32(n * 8)
				append(&input, u8(bits >> 24), u8(bits >> 16), u8(bits >> 8), u8(bits))
				block: [SHA384_LEN]u8
				testing.expect(t, hmac(.SHA384, key[:], input[:], block[:]))
				done += copy(want[done:n], block[:])
			}
			expect_bytes(t, got[:n], want[:n], label)
			by: [KBKDF_OUT_MAX]u8
			testing.expect(t, kbkdf_sha384_by_hmac(key[:], transmute([]u8)label, by[:n]))
			expect_bytes(t, by[:n], want[:n], "by hmac")
		}
	}
	out: [8]u8
	ok, _ := kbkdf_sha384(nil, transmute([]u8)string("x"), out[:])
	testing.expect(t, !ok, "empty key")
	ok, _ = kbkdf_sha384(key[:], nil, out[:])
	testing.expect(t, !ok, "empty label")
}

// The seal context makes the counter: a random start, then step 1. The open
// context opens what it sealed; a changed counter, AAD, salt or tag fails.
@(test)
aead_counter_round_trip :: proc(t: ^testing.T) {
	key: [32]u8
	salt := [4]u8{0xa1, 0xb2, 0xc3, 0xd4}
	for i in 0 ..< len(key) {
		key[i] = u8(0x40 + i)
	}
	seal, open, other: Aead_Ctr
	testing.expect_value(t, aead_ctr_init(&seal, key[:], salt[:], .Seal), Error.None)
	testing.expect_value(t, aead_ctr_init(&open, key[:], salt[:], .Open), Error.None)
	bad_salt := [4]u8{0xa1, 0xb2, 0xc3, 0xd5}
	testing.expect_value(t, aead_ctr_init(&other, key[:], bad_salt[:], .Open), Error.None)
	defer aead_ctr_destroy(&seal)
	defer aead_ctr_destroy(&open)
	defer aead_ctr_destroy(&other)

	aad := [14]u8{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}
	pt := transmute([]u8)string("the quick brown fox jumps over the lazy dog")
	ct := make([]u8, len(pt), context.temp_allocator)
	back := make([]u8, len(pt), context.temp_allocator)
	tag: [AEAD_TAG_LEN]u8

	first: u64
	for i in 0 ..< 1000 {
		c, ok := aead_ctr_next(&seal)
		testing.expect(t, ok, "next")
		if i == 0 {
			first = c
		} else {
			testing.expectf(t, c == first + u64(i), "counter %d: %x, first %x", i, c, first)
		}
		_, again := aead_ctr_next(&seal)
		testing.expect(t, !again, "next twice without seal")
		testing.expect(t, aead_ctr_seal(&seal, aad[:], pt, ct, tag[:]), "seal")
		testing.expect(t, aead_ctr_open(&open, c, aad[:], ct, tag[:], back), "open")
		if i == 0 {
			expect_bytes(t, back, pt, "plaintext")
			testing.expect(t, !aead_ctr_open(&open, c + 1, aad[:], ct, tag[:], back), "other counter")
			testing.expect(t, !aead_ctr_open(&other, c, aad[:], ct, tag[:], back), "other salt")
			aad[5] ~= 1
			testing.expect(t, !aead_ctr_open(&open, c, aad[:], ct, tag[:], back), "other aad")
			aad[5] ~= 1
			tag[3] ~= 0x80
			testing.expect(t, !aead_ctr_open(&open, c, aad[:], ct, tag[:], back), "other tag")
			tag[3] ~= 0x80
			testing.expect(t, aead_ctr_open(&open, c, aad[:], ct, tag[:], back), "open again")
		}
	}
	ind := aead_ctr_indicator(&seal)
	log.infof("fips mode %v, seal indicator %d, open indicator %d", fips_mode(), ind, aead_ctr_indicator(&open))
	if fips_mode() {
		testing.expect_value(t, ind, 1)
	}
	// Two seal contexts of one key start at different random counters.
	s2: Aead_Ctr
	testing.expect_value(t, aead_ctr_init(&s2, key[:], salt[:], .Seal), Error.None)
	c2, _ := aead_ctr_next(&s2)
	testing.expect(t, c2 != first && c2 != first + 1000, "second context has its own random start")
	aead_ctr_destroy(&s2)
}

// A fixed key, salt and counter give a known packet (AES-256-GCM with
// nonce = salt || counter). The vector is GCM test case 16 of McGrew and Viega,
// whose 12-byte IV splits as salt cafebabe and counter facedbaddecaf888.
@(test)
aead_counter_open_vector :: proc(t: ^testing.T) {
	key := unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
	salt := unhex("cafebabe")
	aad := unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
	pt := unhex(
		"d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
	)
	ct := unhex(
		"522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
	)
	tag := unhex("76fc6ece0f4e1768cddf8853bb2d551b")
	open: Aead_Ctr
	testing.expect_value(t, aead_ctr_init(&open, key, salt, .Open), Error.None)
	defer aead_ctr_destroy(&open)
	back := make([]u8, len(ct), context.temp_allocator)
	testing.expect(t, aead_ctr_open(&open, 0xfacedbaddecaf888, aad, ct, tag, back), "open vector")
	expect_bytes(t, back, pt, "plaintext")
}

@(test)
list_fips_filter_keeps_the_order :: proc(t: ^testing.T) {
	Row :: struct {
		list, want: string,
		kept:       int,
	}
	for r in ([]Row {
			{"X25519MLKEM768", "X25519MLKEM768", 1},
			{"SecP384r1MLKEM1024:X25519MLKEM768:X25519", "SecP384r1MLKEM1024:X25519MLKEM768", 2},
			{"X25519:P-384:x448", "P-384", 1},
			{"*X25519/P-384:brainpoolP384r1tls13", "P-384", 1},
			{"*X25519MLKEM768/*X25519:P-256/P-384", "*X25519MLKEM768/P-256/P-384", 3},
			{"X448MLKEM1024:secp256k1", "", 0},
			{"DEFAULT:-X25519:NoSuchGroup", "DEFAULT:-X25519:NoSuchGroup", 2},
		}) {
		buf: [64]u8
		fits, kept := list_fips_filter(buf[:], r.list, fips_lacks_group)
		got := string(cstring(&buf[0]))
		testing.expectf(t, fits && got == r.want && kept == r.kept, "%s -> %q (%d), want %q (%d)", r.list, got, kept, r.want, r.kept)
	}
	buf: [96]u8
	fits, kept := list_fips_filter(buf[:], "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384", fips_lacks_suite)
	testing.expect(t, fits && kept == 1 && string(cstring(&buf[0])) == "TLS_AES_256_GCM_SHA384")
	small: [8]u8
	fits, _ = list_fips_filter(small[:], "X25519MLKEM768", fips_lacks_group)
	testing.expect(t, !fits, "too small")
}

// FIPS mode: a list with no approved entry is refused with its own error.
@(test)
fips_refused_group_list :: proc(t: ^testing.T) {
	if !fips_mode() {
		log.warnf("needs FIPS mode: the filter runs only there")
		return
	}
	_, err := tls_ctx_create({role = .Client, verify = .None, groups = "X25519:X448"})
	testing.expect_value(t, err, Error.Fips_Refused)
	ctx, err2 := tls_ctx_create({role = .Client, verify = .None, groups = "X25519:X25519MLKEM768", tls13_ciphersuites = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"})
	testing.expect_value(t, err2, Error.None)
	if err2 == .None {
		tls_ctx_destroy(&ctx)
	}
	_, err3 := tls_ctx_create({role = .Client, verify = .None, tls13_ciphersuites = "TLS_CHACHA20_POLY1305_SHA256"})
	testing.expect_value(t, err3, Error.Fips_Refused)
}

// The FIPS status names the provider of AES-256-GCM. In a FIPS run the
// checks pass; else the mode is off and nothing is required.
@(test)
fips_status_fields :: proc(t: ^testing.T) {
	st := fips_status()
	testing.expect(t, st.library_version != "", "library version")
	// OpenSSL reports a short dotted version such as "3.5.10" or "4.1.1".
	short_ver := len(st.library_version) >= 3 && st.library_version[0] >= '3' && st.library_version[0] <= '9' && st.library_version[1] == '.' && !strings.contains(st.library_version, " ")
	testing.expect(t, short_ver || NOIR_CRYPTO == "awslc", st.library_version)
	if fips_mode() {
		name: [64]u8
		ver: [64]u8
		prov, v, ok := lib_fips_probe(name[:], ver[:])
		testing.expect(t, ok)
		testing.expect_value(t, prov, FIPS_PROVIDER)
		testing.expect(t, v != "", "module version")
		log.infof("FIPS provider %s %s, library %s", prov, v, st.library_version)
	}
}
