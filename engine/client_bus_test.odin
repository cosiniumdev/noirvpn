// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package engine

import "core:encoding/json"
import "core:strings"
import "core:testing"
import "noir:bus"
import "noir:client"
import "noir:platform/sysnet"
import "noir:proto/config"
import "noir:proto/ossl"
import "noir:proto/push"

@(private = "file")
DNS_BASE :: "client\nremote vpn.example 1194 udp\n<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n"

@(private = "file")
PUSHED_DNS :: "topology subnet,ifconfig 10.8.0.6 255.255.255.0,route-gateway 10.8.0.1,dhcp-option DNS 10.8.0.2,dns server 5 address 10.8.0.1,dns server 9 address 10.8.0.9,dns server 9 transport DoH,dns search-domains corp.example,dhcp-option DOMAIN old.example"

// The two DNS lists of the settings event, as text joined by spaces.
@(private = "file")
dns_lists_for :: proc(t: ^testing.T, conf: string) -> (servers, domains: string) {
	cfg := config.build(config.parse_text(strings.concatenate({DNS_BASE, conf}, context.temp_allocator), "test.conf"))
	defer config.destroy(&cfg)
	testing.expect(t, config.ok(&cfg))
	po: push.Pushed_Options
	testing.expect_value(t, push.pushed_options_parse(&po, PUSHED_DNS), push.Error.None)
	defer push.pushed_options_destroy(&po)
	plan, err := client.plan_build(client.Plan_Input{cfg = &cfg.client, pushed = &po, server = sysnet.Address(sysnet.IP4_Address{203, 0, 113, 7})})
	defer client.plan_destroy(&plan)
	testing.expect_value(t, err, client.Plan_Error.None)

	w: bus.Writer
	bus.writer_init(&w)
	defer bus.writer_destroy(&w)
	bus.begin_obj(&w)
	client_dns_lists(&w, len(cfg.client.dns_options) > 0, &plan, &po)
	bus.end(&w)
	v, perr := json.parse(transmute([]u8)bus.writer_string(&w), .JSON, true, context.temp_allocator)
	testing.expect_value(t, perr, json.Error.None)
	obj := v.(json.Object)
	join :: proc(a: json.Value) -> string {
		parts := make([dynamic]string, context.temp_allocator)
		for e in a.(json.Array) {
			append(&parts, string(e.(json.String)))
		}
		return strings.join(parts[:], " ", context.temp_allocator)
	}
	return join(obj["dns_servers"]), join(obj["dns_domains"])
}

@(test)
test_tunnel_settings_dns_lists :: proc(t: ^testing.T) {
	// No local DNS line: the pushed lists, as they were pushed.
	servers, domains := dns_lists_for(t, "")
	testing.expect_value(t, servers, "10.8.0.2 10.8.0.1 10.8.0.9")
	testing.expect_value(t, domains, "old.example corp.example")
	// Local lines: the merged lists that the plan applies.
	servers, domains = dns_lists_for(t, "dns server 0 address 192.0.2.53\ndhcp-option DOMAIN home.example\n")
	testing.expect_value(t, servers, "192.0.2.53 10.8.0.1")
	testing.expect_value(t, domains, "corp.example home.example old.example")
}

// The `handshake` object and the log line of a finished handshake.
@(test)
test_handshake_object :: proc(t: ^testing.T) {
	d := new(Daemon)
	defer free(d)
	object :: proc(t: ^testing.T, d: ^Daemon) -> json.Value {
		w: bus.Writer
		bus.writer_init(&w)
		defer bus.writer_destroy(&w)
		bus.begin_obj(&w)
		client_write_handshake(&w, d)
		bus.end(&w)
		v, perr := json.parse(transmute([]u8)bus.writer_string(&w), .JSON, true, context.temp_allocator)
		testing.expect_value(t, perr, json.Error.None)
		return v.(json.Object)["handshake"]
	}
	_, is_null := object(t, d).(json.Null)
	testing.expect(t, is_null, "null before the handshake")

	name :: proc(n: ^ossl.Tls_Name, s: string) {
		n.len = u8(copy(n.buf[:], s))
	}
	h := &d.s.handshake
	h.ok = true
	name(&h.version, "TLSv1.3")
	name(&h.cipher, "TLS_AES_256_GCM_SHA384")
	name(&h.group, "X25519MLKEM768")
	h.peer_key = .Mldsa65
	o := object(t, d).(json.Object)
	testing.expect_value(t, string(o["tls"].(json.String)), "TLSv1.3")
	testing.expect_value(t, string(o["cipher"].(json.String)), "TLS_AES_256_GCM_SHA384")
	testing.expect_value(t, string(o["group"].(json.String)), "X25519MLKEM768")
	testing.expect_value(t, bool(o["group_pq"].(json.Boolean)), true)
	testing.expect_value(t, string(o["server_key"].(json.String)), "ML-DSA-65")
	testing.expect_value(t, bool(o["server_key_pq"].(json.Boolean)), true)
	testing.expect_value(t, handshake_line(h, "server"), "TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange X25519MLKEM768 (post-quantum), server key ML-DSA-65 (post-quantum)")

	name(&h.group, "x25519")
	h.peer_key = .Ed25519
	o = object(t, d).(json.Object)
	testing.expect_value(t, bool(o["group_pq"].(json.Boolean)), false)
	testing.expect_value(t, bool(o["server_key_pq"].(json.Boolean)), false)
	testing.expect_value(t, handshake_line(h, "server"), "TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange x25519 (classical), server key Ed25519 (classical)")
}
