// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package noirnet

@(require) import "core:os" // HOSTS_FIRST only
@(require) import "core:strings" // HOSTS_FIRST only
import "core:testing"

// Only literals are tested for sure: the test host may have no resolver.

@(test)
resolve_ipv4_literal :: proc(t: ^testing.T) {
	eps, err := resolve("192.0.2.5", 1194)
	defer delete(eps)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, len(eps), 1)
	if len(eps) == 1 {
		testing.expect_value(t, eps[0].address, Address(IP4_Address{192, 0, 2, 5}))
		testing.expect_value(t, eps[0].port, 1194)
	}
}

@(test)
resolve_ipv6_literals :: proc(t: ^testing.T) {
	want := Address(IP6_Address{0x2001, 0x0db8, 0, 0, 0, 0, 0, 1})
	for text in ([?]string{"2001:db8::1", "[2001:db8::1]"}) {
		eps, err := resolve(text, 443)
		testing.expect_value(t, err, Error.None)
		testing.expect_value(t, len(eps), 1)
		if len(eps) == 1 {
			testing.expect_value(t, eps[0].address, want)
			testing.expect_value(t, eps[0].port, 443)
		}
		delete(eps)
	}
}

@(test)
resolve_filters_literals_by_family :: proc(t: ^testing.T) {
	eps, err := resolve("192.0.2.5", 1, .V6_Only)
	testing.expect_value(t, err, Error.Resolve_Failed)
	testing.expect(t, eps == nil)
	eps, err = resolve("::1", 1, .V4_Only)
	testing.expect_value(t, err, Error.Resolve_Failed)
	testing.expect(t, eps == nil)
	eps, err = resolve("::1", 1, .V6_Only)
	testing.expect_value(t, err, Error.None)
	delete(eps)
}

@(test)
resolve_rejects_bad_names :: proc(t: ^testing.T) {
	for name in ([?]string{"", "[]", "host:1194", "2001:db8::zz", "bad name", "-bad.example"}) {
		eps, err := resolve(name, 1)
		testing.expectf(t, err == .Resolve_Failed, "%q: got %v", name, err)
		testing.expect(t, eps == nil)
	}
}

@(test)
resolve_localhost_if_the_host_can :: proc(t: ^testing.T) {
	// The host may have no resolver (a container with no network), so a
	// failure is fine. If it works, the results must be loopback.
	eps, err := resolve("localhost", 5)
	defer delete(eps)
	if err != .None {
		return
	}
	testing.expect(t, len(eps) > 0)
	for ep in eps {
		testing.expect_value(t, ep.port, 5)
		switch a in ep.address {
		case IP4_Address:
			testing.expect_value(t, a[0], 127)
		case IP6_Address:
			testing.expect_value(t, a, IP6_Address{0, 0, 0, 0, 0, 0, 0, 1})
		}
	}
}

@(rodata, private = "file")
HOSTS_TEXT := `# a comment line
::1             localhost ip6-localhost
127.0.0.1       localhost
192.0.2.7       Gate.Example gate   # a comment after the names
2001:db8::7     gate.example
fe80::1%lo0     gate.example
198.51.100.1    other.example
not-an-address  gate.example
`

@(test)
hosts_text_gives_ipv4_first :: proc(t: ^testing.T) {
	list: [dynamic]Endpoint
	defer delete(list)
	hosts_find(HOSTS_TEXT, "GATE.example", 53, .Any, &list)
	testing.expect_value(t, len(list), 2)
	if len(list) == 2 {
		testing.expect_value(t, list[0].address, Address(IP4_Address{192, 0, 2, 7}))
		testing.expect_value(t, list[1].address, Address(IP6_Address{0x2001, 0x0db8, 0, 0, 0, 0, 0, 7}))
		testing.expect_value(t, list[0].port, 53)
	}

	clear(&list)
	hosts_find(HOSTS_TEXT, "localhost", 1, .Any, &list)
	testing.expect_value(t, len(list), 2)
	if len(list) == 2 {
		testing.expect_value(t, list[0].address, Address(IP4_Address{127, 0, 0, 1}))
	}
}

@(test)
hosts_text_filters_by_family :: proc(t: ^testing.T) {
	list: [dynamic]Endpoint
	defer delete(list)
	hosts_find(HOSTS_TEXT, "gate.example", 1, .V6_Only, &list)
	testing.expect_value(t, len(list), 1)
	clear(&list)
	hosts_find(HOSTS_TEXT, "gate.example", 1, .V4_Only, &list)
	testing.expect_value(t, len(list), 1)
	clear(&list)
	hosts_find(HOSTS_TEXT, "other.example", 1, .V6_Only, &list)
	testing.expect_value(t, len(list), 0)
	// A word of a comment is not a name.
	hosts_find(HOSTS_TEXT, "comment", 1, .Any, &list)
	testing.expect_value(t, len(list), 0)
}

// A name of the hosts file resolves with no name server (an empty resolv.conf).
@(test)
resolve_uses_the_hosts_file :: proc(t: ^testing.T) {
	when HOSTS_FIRST {
		dir, derr := os.make_directory_temp("", "noirnet-*", context.allocator)
		if !testing.expect_value(t, derr, nil) {
			return
		}
		defer delete(dir)
		defer os.remove_all(dir)
		path := strings.concatenate({dir, "/hosts"}, context.temp_allocator)
		testing.expect_value(t, os.write_entire_file(path, HOSTS_TEXT), nil)
		old := hosts_file
		hosts_file = path
		defer hosts_file = old
		eps, err := resolve("gate", 8080)
		defer delete(eps)
		testing.expect_value(t, err, Error.None)
		testing.expect_value(t, len(eps), 1)
		if len(eps) == 1 {
			testing.expect_value(t, eps[0].address, Address(IP4_Address{192, 0, 2, 7}))
			testing.expect_value(t, eps[0].port, 8080)
		}
	}
}
