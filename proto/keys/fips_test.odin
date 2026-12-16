// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package keys

import "core:testing"
import "noir:proto/ossl"
import "noir:proto/wire"

// FIPS chain for E1 = 00..2f, generated with Python hmac + hashlib over the
// PRF input [1]_32 || "noir fips " || label || 00 || [L]_32.
@(private = "file")
FIPS_E1 :: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
@(private = "file")
FIPS_K1 :: "d8b0aaaf24880aea826d921f443f6c00f774e8ea242d74c8feff8ec7e9ce4a11"
@(private = "file")
FIPS_S1 :: "d6f09710"
@(private = "file")
FIPS_E2 :: "ff4b3a735a734d821f1c80f6bd0a3601c2e385efee3d0399c8b9390fad16231a2e96b02c36fcb647833aafdfe0ba4c0e"
@(private = "file")
FIPS_K2 :: "f2e60ac4c242f96d7401686cd4c49f05445ffeef3e90135c4f4e4d158d635625"
@(private = "file")
FIPS_S2 :: "7399bca6"

@(test)
fips_chain_vectors :: proc(t: ^testing.T) {
	k: Epoch_Key
	testing.expect_value(t, epoch_send_init(&k, unhex(FIPS_E1), 32, kbkdf = true), Error.None)
	testing.expect_value(t, k.chain, Epoch_Hash.Kbkdf_Sha384)
	expect_bytes(t, k.key[:32], unhex(FIPS_K1), "K1")
	expect_bytes(t, k.iv[:FIPS_SALT_LEN], unhex(FIPS_S1), "S1")
	zero: [8]u8
	expect_bytes(t, k.iv[FIPS_SALT_LEN:], zero[:], "rest of iv")
	testing.expect_value(t, epoch_send_advance(&k, 2), Error.None)
	expect_bytes(t, k.key[:32], unhex(FIPS_K2), "K2")
	expect_bytes(t, k.iv[:FIPS_SALT_LEN], unhex(FIPS_S2), "S2")

	// E2 itself, by the KDF of the chain.
	e2: [48]u8
	testing.expect_value(t, fips_kdf(unhex(FIPS_E1), "datakey upd", e2[:]), Error.None)
	expect_bytes(t, e2[:], unhex(FIPS_E2), "E2")

	// The receive chain holds the same keys.
	r: Epoch_Recv
	_, err := epoch_recv_init(&r, unhex(FIPS_E1), 32, kbkdf = true)
	testing.expect_value(t, err, Error.None)
	slot, class := epoch_recv_lookup(&r, 2)
	testing.expect_value(t, class, Epoch_Class.Future)
	expect_bytes(t, r.slots[slot].key[:32], unhex(FIPS_K2), "receive K2")
	epoch_recv_wipe(&r)
	epoch_key_wipe(&k)
}

@(test)
fips_chain_bad_arguments :: proc(t: ^testing.T) {
	k: Epoch_Key
	e: [48]u8
	e[0] = 1
	testing.expect_value(t, epoch_key_set(&k, 1, e[:32], 32, kbkdf = true), Error.Bad_Argument)
	testing.expect_value(t, epoch_key_set(&k, 1, e[:], 16, kbkdf = true), Error.Bad_Argument)
	testing.expect_value(t, epoch_key_set(&k, 1, e[:], 32, kbkdf = true), Error.None)
}

// `derive_material` with the FIPS chain takes 48-byte roots at offsets 0 and 128.
@(test)
fips_material_roots :: proc(t: ^testing.T) {
	export: [EXPORT_LEN]u8
	for i in 0 ..< EXPORT_LEN {
		export[i] = u8(i)
	}
	m, err := derive_material(export[:], wire.Role.Client, ossl.Aead_Cipher.AES_256_GCM, .Kbkdf_Sha384)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, len(epoch_root(&m.send)), 48)
	expect_bytes(t, epoch_root(&m.send), export[0:48], "client send E1")
	expect_bytes(t, epoch_root(&m.recv), export[128:176], "client recv E1")
	material_wipe(&m)
}

@(test)
fips_format_basics :: proc(t: ^testing.T) {
	testing.expect_value(t, format_name(.Fips), "epoch-fips")
	testing.expect(t, format_has_epochs(.Fips) && format_has_epochs(.Epoch) && !format_has_epochs(.Baseline))
	testing.expect_value(t, usage_limit(.AES_256_GCM, .Fips), USAGE_LIMIT_FULL)
	p := Rekey_Policy{cipher = .AES_256_GCM, format = .Fips}
	u := Key_Usage{tx_epoch = EPOCH_REKEY_AT}
	testing.expect_value(t, rekey_check(&p, 0, 0, &u), Rekey_Reason.Epoch_Limit)
}
