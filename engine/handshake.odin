// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package engine

// What the control channel's TLS handshake agreed: a log line when the tunnel
// comes up, another after a renegotiation that agreed something else, and the
// `handshake` object of `client.tunnel_settings` and `status`. The server uses
// the same line and object for each client (cmd/noirvpn).

import "core:fmt"
import "noir:bus"
import "noir:proto/ossl"
import "noir:proto/session"

// "TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange X25519MLKEM768 (post-quantum),
// server key ML-DSA-65 (post-quantum)". `peer` names the other end: "server"
// on a client, "client" on a server.
handshake_line :: proc(h: ^ossl.Tls_Summary, peer: string) -> string {
	kind :: proc(pq: bool) -> string {
		return "post-quantum" if pq else "classical"
	}
	group := ossl.tls_name_text(&h.group)
	return fmt.tprintf(
		"%s, %s, key exchange %s (%s), %s key %s (%s)",
		ossl.tls_name_text(&h.version),
		ossl.tls_name_text(&h.cipher),
		group,
		kind(ossl.tls_group_is_pq(group)),
		peer,
		ossl.pub_key_type_name(h.peer_key),
		kind(ossl.pub_key_type_is_pq(h.peer_key)),
	)
}

// True when two summaries agree on everything.
handshake_same :: proc(a, b: ^ossl.Tls_Summary) -> bool {
	same := a.ok == b.ok && a.peer_key == b.peer_key
	same &&= ossl.tls_name_text(&a.version) == ossl.tls_name_text(&b.version)
	same &&= ossl.tls_name_text(&a.cipher) == ossl.tls_name_text(&b.cipher)
	same &&= ossl.tls_name_text(&a.group) == ossl.tls_name_text(&b.group)
	return same
}

// The `handshake` object, or null before the first handshake is done.
// `key_field` is "server_key" on a client and "client_key" on a server; the
// flag beside it adds "_pq".
write_handshake :: proc(w: ^bus.Writer, h: ^ossl.Tls_Summary, key_field: string) {
	if !h.ok {
		bus.kv_null(w, "handshake")
		return
	}
	group := ossl.tls_name_text(&h.group)
	bus.kv_obj(w, "handshake")
	bus.kv_str(w, "tls", ossl.tls_name_text(&h.version))
	bus.kv_str(w, "cipher", ossl.tls_name_text(&h.cipher))
	bus.kv_str(w, "group", group)
	bus.kv_bool(w, "group_pq", ossl.tls_group_is_pq(group))
	bus.kv_str(w, key_field, ossl.pub_key_type_name(h.peer_key))
	bus.kv_bool(w, fmt.tprintf("%s_pq", key_field), ossl.pub_key_type_is_pq(h.peer_key))
	bus.end(w)
}

// The tunnel is up: logs the handshake of the first key.
handshake_log_up :: proc(d: ^Daemon) {
	h := session.session_handshake(&d.s)
	d.hs_seen = h^
	if !h.ok {
		return
	}
	logf(.Notice, "control channel: %s", handshake_line(h, "server"))
	if d.cfg.tls.pq_mode == .Prefer && !ossl.tls_group_is_pq(ossl.tls_name_text(&h.group)) {
		logf(.Warn, "the key exchange is classical because the server did not take a post-quantum group (pq-mode prefer)")
	}
}

// A new data key is installed: logs its handshake when it agreed something
// other than the last one.
handshake_log_rekey :: proc(d: ^Daemon) {
	h := session.session_handshake(&d.s)
	if !h.ok || handshake_same(h, &d.hs_seen) {
		return
	}
	logf(.Notice, "control channel after the renegotiation: %s", handshake_line(h, "server"))
	d.hs_seen = h^
}

// The `handshake` object of a client.
client_write_handshake :: proc(w: ^bus.Writer, d: ^Daemon) {
	write_handshake(w, session.session_handshake(&d.s), "server_key")
}
