// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

// Benchmark for package crypt: seal and open of whole P_DATA_V2 packets. One
// thread, all formats, all three ciphers, two payload sizes, then the cost of
// one move of the send epoch.
//
//	odin run proto/crypt/bench -collection:noir=. -o:speed
//	odin run proto/crypt/bench -collection:noir=. -o:speed -- -time=500 -reps=5
//	build/musl.sh proto/crypt/bench crypt_bench && build/run-musl.sh crypt_bench
//	NOIR_CRYPTO=awslc build/musl.sh proto/crypt/bench crypt_bench_awslc -define:NOIR_CRYPTO=awslc
//
// Options (after `--`):
//
//	-time=300   milliseconds per measurement
//	-reps=3     repeat each measurement and report the best (least noise)
//	-sizes=64,1400   payload sizes in bytes
//
// - "seal" = `tx_seal`: packet id, header, AEAD, usage counters.
// - "open" = `rx_open`: header checks, AEAD, replay window, usage counters. Each
//   open is of a different genuine packet (a batch is sealed first, its replay
//   window reset between rounds), so the replay check does real work.
// - Sizes are the payload (tunnel packet). Wire packet: +24 bytes (baseline), +28
//   (epoch), +30 (fips).
// - The epoch format derives its keys with SHA-384 (`aead-epoch-sha384`); the
//   fips format exists for AES-256-GCM only.
// - "epoch move": `tx_seal` with a send epoch that moves every MOVE_EVERY
//   packets, against no move; the difference per move is the time to derive
//   the next epoch key and set up its AES-GCM context.
// - In FIPS mode (OPENSSL_CONF with fips=yes) the AES-GCM override is off; a
//   build that registers one runs the epoch and baseline rows on it otherwise.
//
// All formats of one cipher and size run in turns (baseline, epoch, fips,
// baseline, ...), each keeping its best round, so machine load changes move
// all. The epoch and fips rows end with the difference to the baseline row.
package crypt_bench

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:time"
import "noir:proto/crypt"
import "noir:proto/keys"
import "noir:proto/ossl"

BATCH :: 1024
DEFAULT_SIZES := [?]int{64, 1400}

Options :: struct {
	duration: time.Duration,
	reps:     int,
	sizes:    []int,
}

parse_options :: proc() -> (o: Options) {
	o.duration = 300 * time.Millisecond
	o.reps = 3
	o.sizes = DEFAULT_SIZES[:]
	for arg in os.args[1:] {
		switch {
		case strings.has_prefix(arg, "-time="):
			o.duration = time.Duration(strconv.parse_int(arg[len("-time="):]) or_else 300) * time.Millisecond
		case strings.has_prefix(arg, "-reps="):
			o.reps = max(1, strconv.parse_int(arg[len("-reps="):]) or_else 3)
		case strings.has_prefix(arg, "-sizes="):
			list := make([dynamic]int)
			for part in strings.split(arg[len("-sizes="):], ",", context.temp_allocator) {
				n, ok := strconv.parse_int(part)
				if ok && n > 0 {
					append(&list, n)
				}
			}
			o.sizes = list[:]
		case:
			fmt.eprintfln("unknown option %q (see the comment at the top of main.odin)", arg)
			os.exit(2)
		}
	}
	return
}

// Everything one measurement needs.
Rig :: struct {
	client, server: crypt.Data_Key,
	format:         keys.Format,
	size:           int,
	plain:          []u8,
	out:            []u8, // sealed packet
	plain_out:      []u8, // opened payload
	packets:        [BATCH][]u8, // genuine packets for the open test
}

rig_init :: proc(r: ^Rig, format: keys.Format, cipher: ossl.Aead_Cipher, size: int, opts: crypt.Key_Options = {}) -> bool {
	r.format = format
	r.size = size
	export: [keys.EXPORT_LEN]u8
	for &b, i in export {
		b = u8(i * 13 + 1)
	}
	hash := keys.Epoch_Hash.Sha384
	if format == .Fips {
		hash = .Kbkdf_Sha384
	}
	cm, e1 := keys.derive_material(export[:], .Client, cipher, hash)
	sm, e2 := keys.derive_material(export[:], .Server, cipher, hash)
	if e1 != .None || e2 != .None {
		return false
	}
	defer keys.material_wipe(&cm)
	defer keys.material_wipe(&sm)
	if crypt.data_key_init(&r.client, format, cipher, 0, &cm, opts) != .None {
		return false
	}
	if crypt.data_key_init(&r.server, format, cipher, 0, &sm, opts) != .None {
		return false
	}
	overhead := crypt.packet_overhead(format)
	r.plain = make([]u8, size)
	for &b, i in r.plain {
		b = u8(i)
	}
	r.plain[0] = 0x45
	r.out = make([]u8, size + overhead)
	r.plain_out = make([]u8, size)
	for i in 0 ..< BATCH {
		r.packets[i] = make([]u8, size + overhead)
		n, err := crypt.tx_seal(&r.client.tx, 1, r.plain, r.packets[i])
		if err != .None || n != size + overhead {
			return false
		}
	}
	return true
}

rig_destroy :: proc(r: ^Rig) {
	crypt.data_key_destroy(&r.client)
	crypt.data_key_destroy(&r.server)
	delete(r.plain)
	delete(r.out)
	delete(r.plain_out)
	for p in r.packets {
		delete(p)
	}
}

// Forget the receive side's replay window and counters, so the batch can be
// opened again.
rx_rewind :: proc(rx: ^crypt.Rx_Key) {
	size: int
	st: ^crypt.Rx_State
	switch &b in rx.body {
	case crypt.Baseline_Rx:
		st = &b.st
	case crypt.Epoch_Rx:
		st = &b.slot[b.chain.current].st
	}
	size = crypt.replay_size(&st.replay)
	st^ = {}
	crypt.replay_init(&st.replay, size)
}

seal_round :: proc(r: ^Rig) -> bool {
	for _ in 0 ..< BATCH {
		_, err := crypt.tx_seal(&r.client.tx, 1, r.plain, r.out)
		if err != .None {
			return false
		}
	}
	return true
}

open_round :: proc(r: ^Rig) -> bool {
	rx_rewind(&r.server.rx)
	for i in 0 ..< BATCH {
		_, err := crypt.rx_open(&r.server.rx, r.packets[i], r.plain_out)
		if err != .None {
			return false
		}
	}
	return true
}

// Rounds of BATCH packets until `duration` has passed. Returns ns per packet.
measure_once :: proc(round: proc(r: ^Rig) -> bool, r: ^Rig, duration: time.Duration) -> (ns_per_packet: f64, ok: bool) {
	start := time.tick_now()
	packets: u64
	for time.tick_since(start) < duration {
		round(r) or_return
		packets += BATCH
	}
	return f64(time.duration_nanoseconds(time.tick_since(start))) / f64(packets), true
}

// The best of `o.reps` measurements of each rig, taken in turns.
measure_turns :: proc(round: proc(r: ^Rig) -> bool, rigs: []^Rig, o: Options) -> (best: [len(keys.Format)]f64, ok: bool) {
	best = max(f64)
	for r in rigs {
		round(r) or_return // warm up
	}
	for _ in 0 ..< o.reps {
		for r, i in rigs {
			ns := measure_once(round, r, o.duration) or_return
			best[i] = min(best[i], ns)
		}
	}
	return best, true
}

// Packets between two moves of the send epoch in the "epoch move" rows.
MOVE_EVERY :: 1024

main :: proc() {
	o := parse_options()
	ovr := ossl.aead_override_start()
	fmt.printfln("backend: %s %s, FIPS mode %v, AES-GCM override: %s", ossl.NOIR_CRYPTO, ossl.backend_version(), ossl.fips_mode(), ovr.table.name if ovr.table.name != "" else ovr.note if ovr.note != "" else "none")
	fmt.println("format\tcipher\tpayload\tseal ns\tseal Gbit/s\topen ns\topen Gbit/s\tseal vs baseline\topen vs baseline")
	gbit :: proc(ns: f64, size: int) -> f64 {
		return f64(size) * 8 / ns // bits per ns = Gbit/s
	}
	for cipher in ossl.Aead_Cipher {
		// The FIPS provider has no ChaCha20-Poly1305.
		if cipher == .CHACHA20_POLY1305 && ossl.fips_mode() {
			continue
		}
		for size in o.sizes {
			rigs: [len(keys.Format)]Rig
			ptrs := make([dynamic]^Rig, context.temp_allocator)
			for format, i in keys.Format {
				if format == .Fips && cipher != .AES_256_GCM {
					continue
				}
				if !rig_init(&rigs[i], format, cipher, size) {
					fmt.eprintfln("setup of %v failed", format)
					os.exit(1)
				}
				append(&ptrs, &rigs[i])
			}
			seal_ns, ok1 := measure_turns(seal_round, ptrs[:], o)
			open_ns, ok2 := measure_turns(open_round, ptrs[:], o)
			if !ok1 || !ok2 {
				fmt.eprintln("operation failed")
				os.exit(1)
			}
			for r, i in ptrs {
				diff_seal, diff_open := "", ""
				if r.format != .Baseline {
					diff_seal = fmt.tprintf("%+.1f%%", (seal_ns[i] / seal_ns[0] - 1) * 100)
					diff_open = fmt.tprintf("%+.1f%%", (open_ns[i] / open_ns[0] - 1) * 100)
				}
				fmt.printfln(
					"%v\t%s\t%d B\t%.1f\t%.2f\t%.1f\t%.2f\t%s\t%s",
					r.format,
					ossl.aead_cipher_name(cipher),
					size,
					seal_ns[i],
					gbit(seal_ns[i], size),
					open_ns[i],
					gbit(open_ns[i], size),
					diff_seal,
					diff_open,
				)
				rig_destroy(r)
			}
		}
	}
	epoch_move_rows(o)
}

// The cost of one move of the send epoch: seal with a move every MOVE_EVERY
// packets against seal without one, AES-256-GCM, the smallest size.
epoch_move_rows :: proc(o: Options) {
	size := o.sizes[0]
	fmt.println()
	fmt.println("format\tpayload\tseal ns (no move)\tseal ns (move every 1024)\tmoves\tus per move")
	for format in ([2]keys.Format{.Epoch, .Fips}) {
		still, moving: Rig
		// The usage limit counts AEAD blocks; one packet of `size` bytes uses
		// blocks_for(size) of them.
		limit := u64(MOVE_EVERY) * keys.blocks_for(size)
		opts := crypt.Key_Options{limit_override = limit} if format == .Epoch else crypt.Key_Options{epoch_packets = MOVE_EVERY}
		if !rig_init(&still, format, .AES_256_GCM, size) || !rig_init(&moving, format, .AES_256_GCM, size, opts) {
			fmt.eprintfln("setup of %v failed", format)
			os.exit(1)
		}
		ptrs := [2]^Rig{&still, &moving}
		before := moving.client.tx.advances
		pkts_before := moving.client.tx.pkts
		ns, ok := measure_turns(seal_round, ptrs[:], o)
		if !ok {
			fmt.eprintln("operation failed")
			os.exit(1)
		}
		moves := moving.client.tx.advances - before
		pkts := moving.client.tx.pkts - pkts_before
		per_move := 0.0
		if moves > 0 {
			per_move = (ns[1] - ns[0]) * f64(pkts) / f64(moves) / 1000
		}
		fmt.printfln("%v\t%d B\t%.1f\t%.1f\t%d\t%.2f", format, size, ns[0], ns[1], moves, per_move)
		rig_destroy(&still)
		rig_destroy(&moving)
	}
}
