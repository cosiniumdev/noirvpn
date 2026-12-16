// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package crypt

import "core:log"
import "core:testing"
import "noir:proto/keys"
import "noir:proto/ossl"

// Test vectors of the FIPS format (data-channel.md 6.9.7), from Python
// hmac + hashlib (KDF) and the `cryptography` AES-GCM: E1 = 00..2f, key id 0,
// peer id 1, epoch 1, counter fffffffffffffffe, payload "noirvpn fips".
@(private = "file")
FIPS_E1 :: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
@(private = "file")
FIPS_PKT :: "480000010001fffffffffffffffec931921f4141fc4b7f696c07c567e0d471618fc6e82dd2f19e5e83d3"

// A receive key with E1 = FIPS_E1.
@(private = "file")
vector_rx :: proc(t: ^testing.T, rx: ^Rx_Key) -> bool {
	m := keys.Dir_Material {
		key_len = 32,
		hash    = .Kbkdf_Sha384,
	}
	copy(m.e1[:], unhex(FIPS_E1))
	return testing.expect_value(t, rx_init(rx, .Fips, .AES_256_GCM, 0, &m), Error.None)
}

// The pair of the FIPS format with options for each side.
@(private = "file")
fips_pair :: proc(t: ^testing.T, c_opts, s_opts: Key_Options, seed: u8 = 7) -> (client, server: Data_Key, ok: bool) {
	export := fake_export(seed)
	cm, _ := keys.derive_material(export[:], .Client, .AES_256_GCM, .Kbkdf_Sha384)
	sm, _ := keys.derive_material(export[:], .Server, .AES_256_GCM, .Kbkdf_Sha384)
	defer keys.material_wipe(&cm)
	defer keys.material_wipe(&sm)
	if !testing.expect_value(t, data_key_init(&client, .Fips, .AES_256_GCM, 0, &cm, c_opts), Error.None) {
		return
	}
	if !testing.expect_value(t, data_key_init(&server, .Fips, .AES_256_GCM, 0, &sm, s_opts), Error.None) {
		data_key_destroy(&client)
		return
	}
	return client, server, true
}

@(test)
fips_receiver_vector :: proc(t: ^testing.T) {
	rx: Rx_Key
	if !vector_rx(t, &rx) {
		return
	}
	defer rx_destroy(&rx)
	pkt := unhex(FIPS_PKT)
	out: [64]u8

	// A changed counter, epoch or tag does not open.
	for pos in ([]int{7, 13, 20, len(pkt) - 1}) {
		bad := make([]u8, len(pkt), context.temp_allocator)
		copy(bad, pkt)
		bad[pos] ~= 0x01
		_, err := rx_open(&rx, bad, out[:])
		testing.expectf(t, err == .Bad_Tag, "byte %d changed: %v", pos, err)
	}
	bad := make([]u8, len(pkt), context.temp_allocator)
	copy(bad, pkt)
	bad[5] = 2 // epoch 2: a future key, which does not open it
	_, err := rx_open(&rx, bad, out[:])
	testing.expect_value(t, err, Error.Bad_Tag)
	testing.expect_value(t, rx_epoch(&rx), 1)

	res, oerr := rx_open(&rx, pkt, out[:])
	testing.expect_value(t, oerr, Error.None)
	testing.expect_value(t, res.id, 0xfffffffffffffffe)
	testing.expect_value(t, res.peer_id, 1)
	testing.expect_value(t, string(out[:res.n]), "noirvpn fips")
	_, oerr = rx_open(&rx, pkt, out[:])
	testing.expect_value(t, oerr, Error.Replay)

	// Another salt with the right key does not open it.
	k: keys.Epoch_Key
	_ = keys.epoch_send_init(&k, unhex(FIPS_E1), 32, kbkdf = true)
	kc: Key_Ctx
	salt := k.iv
	salt[0] ~= 1
	testing.expect_value(t, key_ctx_init_fips(&kc, k.key[:32], salt[:4], .Open), Error.None)
	_, oerr = fips_open(&kc, pkt, out[:])
	testing.expect_value(t, oerr, Error.Bad_Tag)
	key_ctx_destroy(&kc)
	testing.expect_value(t, key_ctx_init_fips(&kc, k.key[:32], k.iv[:4], .Open), Error.None)
	n, ferr := fips_open(&kc, pkt, out[:])
	testing.expect_value(t, ferr, Error.None)
	testing.expect_value(t, n, 12)
	key_ctx_destroy(&kc)
	keys.epoch_key_wipe(&k)
}

// 1000 packets of one epoch: counters with step 1, all open in order; the
// provider says approved in FIPS mode.
@(test)
fips_sender_counter_steps :: proc(t: ^testing.T) {
	client, server, ok := fips_pair(t, {}, {})
	if !ok {
		return
	}
	defer data_key_destroy(&client)
	defer data_key_destroy(&server)
	pt := make([]u8, 100, context.temp_allocator)
	pkt := make([]u8, 100 + packet_overhead(.Fips), context.temp_allocator)
	out := make([]u8, 100, context.temp_allocator)
	first: u64
	for i in 0 ..< 1000 {
		n, err := data_key_seal(&client, 9, pt, pkt)
		testing.expect_value(t, err, Error.None)
		epoch, c, _ := fips_peek(pkt[:n])
		testing.expect_value(t, epoch, 1)
		if i == 0 {
			first = c
		} else if c != first + u64(i) {
			testing.expectf(t, false, "packet %d: counter %x, first %x", i, c, first)
			return
		}
		res, oerr := data_key_open(&server, pkt[:n], out)
		testing.expect_value(t, oerr, Error.None)
		testing.expect_value(t, res.id, c)
	}
	testing.expect_value(t, client.tx.st.last_id, 1000)
	testing.expect_value(t, rx_usage(&server.rx).pid, 1000)
	ind := ossl.aead_ctr_indicator(&client.tx.ctx.ctr)
	log.infof("FIPS mode %v: fips-indicator of the send context %d, first counter %x", ossl.fips_mode(), ind, first)
	if ossl.fips_mode() {
		testing.expect_value(t, ind, 1)
	}
}

// The counter window: random start, a wrap through 2^64, reordering inside the
// window, a replay, a packet older than the window, a jump of 2^32.
@(test)
fips_counter_window :: proc(t: ^testing.T) {
	r: Replay_Window
	replay_init(&r, 64)
	testing.expect(t, ctr_check(&r, 0), "empty window: 0 is valid")
	start := max(u64) - 3
	testing.expect(t, ctr_accept(&r, start), "first")
	testing.expect(t, !ctr_accept(&r, start), "replay of the first")
	testing.expect(t, ctr_accept(&r, start + 2), "skip one")
	testing.expect(t, ctr_accept(&r, 1), "through the wrap: max-3 + 5 = 1")
	testing.expect_value(t, r.top, 1)
	testing.expect(t, ctr_accept(&r, 0), "0 behind the top")
	testing.expect(t, ctr_accept(&r, max(u64)), "max behind the top")
	testing.expect(t, ctr_accept(&r, start + 1), "the gap before the wrap")
	testing.expect(t, !ctr_accept(&r, start + 2), "replay before the wrap")
	testing.expect(t, !ctr_accept(&r, 0), "replay of 0")
	// Older than the window: top 1, size 64 -> 1 - 64 (wrapped) is too old.
	top := r.top
	testing.expect(t, ctr_check(&r, top - 63), "top - 63: the oldest inside")
	testing.expect(t, !ctr_check(&r, top - 64), "top - 64: too old")
	// A forward step of 2^32 or more is never valid.
	testing.expect(t, !ctr_check(&r, 1 + (u64(1) << 32)), "step 2^32")
	testing.expect(t, ctr_check(&r, 1 + (u64(1) << 32) - 1), "step 2^32 - 1")
	// Far behind (half the counter space) is old, not new.
	testing.expect(t, !ctr_check(&r, 1 + (u64(1) << 63)), "2^63 away")
	// A big step clears the window.
	testing.expect(t, ctr_accept(&r, 1000), "step 999")
	testing.expect(t, ctr_accept(&r, 999), "999 fresh after the clear")
	testing.expect(t, !ctr_check(&r, 1000 - 64), "old")
}

// The receive side through a wrap of the counter at 2^64, with packets sealed
// at chosen counters (a plain AES-GCM context with nonce salt || counter).
@(test)
fips_receiver_wrap :: proc(t: ^testing.T) {
	rx: Rx_Key
	if !vector_rx(t, &rx) {
		return
	}
	defer rx_destroy(&rx)
	k: keys.Epoch_Key
	_ = keys.epoch_send_init(&k, unhex(FIPS_E1), 32, kbkdf = true)
	defer keys.epoch_key_wipe(&k)
	seal: ossl.Aead
	testing.expect_value(t, ossl.aead_init_library(&seal, .AES_256_GCM, k.key[:32], .Seal), ossl.Error.None)
	defer ossl.aead_destroy(&seal)
	make_pkt :: proc(seal: ^ossl.Aead, salt: []u8, c: u64) -> []u8 {
		pkt := make([]u8, FIPS_HEADROOM + 4 + FIPS_TAILROOM, context.temp_allocator)
		pkt[0] = 0x48
		pkt[3] = 1
		pkt[5] = 1
		for i in 0 ..< 8 {
			pkt[6 + i] = u8(c >> uint(56 - 8 * i))
		}
		nonce: [12]u8
		copy(nonce[:4], salt)
		copy(nonce[4:], pkt[6:14])
		pt := [4]u8{0x45, 1, 2, 3}
		_ = ossl.aead_seal(seal, nonce[:], pkt[:FIPS_AD_LEN], pt[:], pkt[FIPS_HEADROOM:][:4], pkt[FIPS_HEADROOM + 4:])
		return pkt
	}
	order := []u64{max(u64) - 2, max(u64), 0, max(u64) - 1, 2, 1}
	out: [8]u8
	for c in order {
		res, err := rx_open(&rx, make_pkt(&seal, k.iv[:4], c), out[:])
		testing.expectf(t, err == .None, "counter %x: %v", c, err)
		testing.expect_value(t, res.id, c)
	}
	_, err := rx_open(&rx, make_pkt(&seal, k.iv[:4], 0), out[:])
	testing.expect_value(t, err, Error.Replay)
	_, err = rx_open(&rx, make_pkt(&seal, k.iv[:4], max(u64) - 70), out[:])
	testing.expect_value(t, err, Error.Replay)
}

// Epoch moves at a small packet limit, client and server at different limits
// and rates. Each side follows the other; no packet is lost.
@(test)
fips_epoch_moves_both_directions :: proc(t: ^testing.T) {
	client, server, ok := fips_pair(t, {epoch_packets = 7}, {epoch_packets = 23})
	if !ok {
		return
	}
	defer data_key_destroy(&client)
	defer data_key_destroy(&server)
	pt := make([]u8, 64, context.temp_allocator)
	pkt := make([]u8, 64 + packet_overhead(.Fips), context.temp_allocator)
	out := make([]u8, 64, context.temp_allocator)
	for round in 0 ..< 200 {
		// Client: 3 packets for each server packet.
		for _ in 0 ..< 3 {
			n, err := data_key_seal(&client, 1, pt, pkt)
			testing.expect_value(t, err, Error.None)
			_, oerr := data_key_open(&server, pkt[:n], out)
			if !testing.expectf(t, oerr == .None, "round %d client to server: %v", round, oerr) {
				return
			}
		}
		n, err := data_key_seal(&server, 1, pt, pkt)
		testing.expect_value(t, err, Error.None)
		_, oerr := data_key_open(&client, pkt[:n], out)
		if !testing.expectf(t, oerr == .None, "round %d server to client: %v", round, oerr) {
			return
		}
		// The send epoch is never lower than the receive epoch.
		testing.expect(t, tx_epoch(&client.tx) >= rx_epoch(&client.rx))
		testing.expect(t, tx_epoch(&server.tx) >= rx_epoch(&server.rx))
	}
	// 600 packets at 7 per epoch: the client is at epoch 86. The server
	// follows it, so both directions move fast.
	log.infof("epochs: client tx %d rx %d, server tx %d rx %d", tx_epoch(&client.tx), rx_epoch(&client.rx), tx_epoch(&server.tx), rx_epoch(&server.rx))
	testing.expect(t, tx_epoch(&client.tx) >= 80, "client moved")
	testing.expect_value(t, rx_epoch(&server.rx), tx_epoch(&client.tx))
	testing.expect(t, client.tx.advances > 50 && server.rx.advances > 50)
	testing.expect(t, server.tx.advances > 50, "the server followed")
	testing.expect_value(t, server.rx.pkts, 600)
	testing.expect_value(t, client.rx.pkts, 200)

	// The server alone moves when the client is quiet.
	before := tx_epoch(&server.tx)
	for _ in 0 ..< 23 * 6 {
		n, _ := data_key_seal(&server, 1, pt, pkt)
		_, oerr := data_key_open(&client, pkt[:n], out)
		testing.expect_value(t, oerr, Error.None)
	}
	testing.expect(t, tx_epoch(&server.tx) >= before + 5, "server moved by itself")
	testing.expect_value(t, rx_epoch(&client.rx), tx_epoch(&server.tx))
}

// Under load with reordering: many epoch moves, packets shuffled in groups of
// 48 (inside the replay window and at most two epochs per group). Every packet
// opens once; none is lost or opened twice.
@(test)
fips_epoch_moves_with_reordering :: proc(t: ^testing.T) {
	client, server, ok := fips_pair(t, {epoch_packets = 100}, {})
	if !ok {
		return
	}
	defer data_key_destroy(&client)
	defer data_key_destroy(&server)
	rng := Rng {
		s = 0x9e3779b97f4a7c15,
	}
	GROUP :: 48
	TOTAL :: 2400
	pkts := make([][]u8, GROUP, context.temp_allocator)
	lens: [GROUP]int
	for i in 0 ..< GROUP {
		pkts[i] = make([]u8, 1400 + packet_overhead(.Fips), context.temp_allocator)
	}
	pt := make([]u8, 1400, context.temp_allocator)
	out := make([]u8, 1400, context.temp_allocator)
	opened := 0
	for g in 0 ..< TOTAL / GROUP {
		for i in 0 ..< GROUP {
			size := 1 + rng_below(&rng, 1400)
			rng_fill(&rng, pt[:size])
			n, err := data_key_seal(&client, 3, pt[:size], pkts[i])
			if !testing.expect_value(t, err, Error.None) {
				return
			}
			lens[i] = n
		}
		// Fisher-Yates over the group.
		idx: [GROUP]int
		for i in 0 ..< GROUP {
			idx[i] = i
		}
		for i := GROUP - 1; i > 0; i -= 1 {
			j := rng_below(&rng, i + 1)
			idx[i], idx[j] = idx[j], idx[i]
		}
		for i in idx {
			_, err := data_key_open(&server, pkts[i][:lens[i]], out)
			if !testing.expectf(t, err == .None, "group %d packet %d: %v", g, i, err) {
				return
			}
			opened += 1
		}
		// A replay of the whole group is refused.
		if g == 3 {
			for i in 0 ..< GROUP {
				_, err := data_key_open(&server, pkts[i][:lens[i]], out)
				testing.expect(t, err == .Replay || err == .Unknown_Epoch, "replayed packet refused")
			}
		}
	}
	testing.expect_value(t, opened, TOTAL)
	testing.expect_value(t, server.rx.pkts, TOTAL)
	testing.expect_value(t, tx_epoch(&client.tx), TOTAL / 100)
	testing.expect_value(t, rx_epoch(&server.rx), TOTAL / 100)
	testing.expect(t, server.rx.advances >= 5, "at least 5 epoch moves")
	testing.expect_value(t, server.tx.advances, server.rx.advances)
}

// The usage limit (blocks) moves the epoch too, and the receive key at its
// limit pushes the sender on (rule 3 of 6.9.4).
@(test)
fips_usage_limit_moves_the_epoch :: proc(t: ^testing.T) {
	client, server, ok := fips_pair(t, {limit_override = 500}, {limit_override = 500})
	if !ok {
		return
	}
	defer data_key_destroy(&client)
	defer data_key_destroy(&server)
	pt := make([]u8, 200, context.temp_allocator)
	pkt := make([]u8, 200 + packet_overhead(.Fips), context.temp_allocator)
	out := make([]u8, 200, context.temp_allocator)
	// 200 bytes: 14 blocks + 1 packet each, so 34 packets fill an epoch key.
	for _ in 0 ..< 34 * 4 {
		n, err := data_key_seal(&client, 0, pt, pkt)
		testing.expect_value(t, err, Error.None)
		_, oerr := data_key_open(&server, pkt[:n], out)
		testing.expect_value(t, oerr, Error.None)
	}
	testing.expect_value(t, tx_epoch(&client.tx), 4)
	testing.expect_value(t, tx_epoch(&server.tx), 4)
	testing.expect(t, keys.usage_reached(server.rx.limit, rx_usage(&server.rx)), "receive key of epoch 4 is full")
	// Server: send and receive epoch are equal and the receive key is full:
	// its next packet is of the next epoch.
	n, err := data_key_seal(&server, 0, pt, pkt)
	testing.expect_value(t, err, Error.None)
	epoch, _, _ := fips_peek(pkt[:n])
	testing.expect_value(t, epoch, 5)
	_, oerr := data_key_open(&client, pkt[:n], out)
	testing.expect_value(t, oerr, Error.None)
	testing.expect_value(t, rx_epoch(&client.rx), 5)
}

// At the last epoch the packet limit ends the key.
@(test)
fips_packets_exhausted_at_the_last_epoch :: proc(t: ^testing.T) {
	client, server, ok := fips_pair(t, {epoch_packets = 3}, {})
	if !ok {
		return
	}
	defer data_key_destroy(&client)
	defer data_key_destroy(&server)
	testing.expect_value(t, tx_follow_epoch(&client.tx, keys.EPOCH_MAX), Error.None)
	pt := make([]u8, 10, context.temp_allocator)
	pkt := make([]u8, 10 + packet_overhead(.Fips), context.temp_allocator)
	for _ in 0 ..< 3 {
		_, err := data_key_seal(&client, 0, pt, pkt)
		testing.expect_value(t, err, Error.None)
	}
	_, err := data_key_seal(&client, 0, pt, pkt)
	testing.expect_value(t, err, Error.Packet_Id_Exhausted)
}

// The FIPS format has AES-256-GCM and the KBKDF chain only.
@(test)
fips_refuses_other_material :: proc(t: ^testing.T) {
	export := fake_export(3)
	m, _ := keys.derive_material(export[:], .Client, .AES_256_GCM, .Sha384)
	defer keys.material_wipe(&m)
	dk: Data_Key
	testing.expect_value(t, data_key_init(&dk, .Fips, .AES_256_GCM, 0, &m), Error.Bad_Argument)
	m2, _ := keys.derive_material(export[:], .Client, .AES_128_GCM, .Kbkdf_Sha384)
	defer keys.material_wipe(&m2)
	testing.expect_value(t, data_key_init(&dk, .Fips, .AES_128_GCM, 0, &m2), Error.Bad_Argument)
}
