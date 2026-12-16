import json
import os
import unittest

import helpers
import optforms
import ovpnconf
from tools import gen_options  # noqa: E402


class GeneratorTest(unittest.TestCase):
    DOC = """## Supported

| Option | Applies to | Arguments | Pushable | Notes |
|---|---|---|---|---|
| `port` | both | 1 |  | local and remote port |
| `remote` | client | 1-3 |  | client only |
| `bus-allow` | both | 3+ |  | map a uid, gid or SID to bus roles: bus-allow uid|gid|sid id role... |
| `ifconfig-push` | server | 2-3 |  | fixed tunnel address for one client; only valid in a client config file |
| `client-to-client` | server | 0 |  | forward traffic between clients |

## New in noirvpn

| Option | Applies to | Arguments | Pushable | Notes |
|---|---|---|---|---|
| `peer-keys` | server | 1 |  | peers file |

## Not applied yet

| Option | Applies to | Arguments | Pushable | Notes |
|---|---|---|---|---|
| `mark` | both | 1 |  | not applied yet (warning): the firewall mark is not set |
| `mlock` | both | 0 |  | not applied yet (warning): memory is not locked |

## Ignored (warning)

| Option | Applies to | Arguments | Pushable | Notes |
|---|---|---|---|---|
| `dh` | both | 1 |  | no effect |
"""

    def test_parse(self):
        rows = {r["name"]: r for r in gen_options.parse_doc(self.DOC)}
        self.assertEqual(set(rows), {"port", "bus-allow", "client-to-client", "peer-keys", "mark"})
        self.assertEqual((rows["bus-allow"]["min"], rows["bus-allow"]["max"]), (3, None))
        self.assertEqual((rows["port"]["min"], rows["port"]["max"]), (1, 1))
        self.assertEqual(rows["client-to-client"]["max"], 0)
        self.assertIn("uid|gid|sid", rows["bus-allow"]["note"])
        self.assertEqual(rows["mark"]["status"], "not_applied")
        self.assertNotIn("mlock", rows)
        self.assertEqual(rows["peer-keys"]["status"], "new")
        self.assertTrue(rows["bus-allow"]["repeat"])

    def test_checked_in_file_is_current(self):
        doc = os.path.join(helpers.ROOT, "docs", "options.md")
        if not os.path.exists(doc):
            self.skipTest("docs/options.md is not here")
        with open(doc, encoding="utf-8") as f:
            want = gen_options.build(f.read())
        with open(os.path.join(helpers.APP, "options.json"), encoding="utf-8") as f:
            have = json.load(f)
        self.assertEqual(have, want)


class OptionsTest(unittest.TestCase):
    def test_required_options_present(self):
        opts = optforms.all_options()
        for n in ("server", "port", "proto", "topology", "keepalive", "cert", "key", "ca",
                  "crl-verify", "peer-keys", "peer-keys-mode", "tls-crypt", "bus-control",
                  "bus-events", "bus-allow", "stats-interval", "client-to-client", "push", "verb"):
            self.assertIn(n, opts)
        self.assertNotIn("remote", opts)
        for gone in ("ccd-exclusive", "dev", "dev-type", "persist-tun", "bind", "tls-server", "mlock",
                     "dco-socket", "disable-dco"):
            self.assertNotIn(gone, opts)

    def test_groups(self):
        ids = [g["id"] for g in optforms.load_options()["groups"]]
        for want in ("network", "service", "identity", "tls", "datapath", "bus", "logging", "other"):
            self.assertIn(want, ids)

    def test_defaults(self):
        d = optforms.defaults("srv", "/etc/noirvpn/server")
        self.assertEqual(d["server"], [["10.8.0.0", "255.255.255.0"]])
        self.assertEqual(d["bus-control"], [["/run/noirvpn/srv.control", "mode", "0660"]])
        self.assertEqual(d["bus-events"], [["/run/noirvpn/srv.events", "mode", "0640"]])
        self.assertEqual(d["bus-allow"], [["uid", "0", "admin"]])
        self.assertEqual(d["peer-keys-mode"], [["either"]])
        self.assertEqual(d["keepalive"], [["10", "60"]])

    def test_parse_form_arity_and_flags(self):
        opts = optforms.all_options()
        v, e = optforms.parse_form({"o.client-to-client": "on", "o.keepalive": "10 60",
                                    "o.push": 'route 1.2.3.0 255.255.255.0\n\n"dhcp-option DNS 1.1.1.1"'}, opts)
        self.assertEqual(e, [])
        self.assertEqual(v["client-to-client"], [[]])
        self.assertEqual(v["push"], [["route 1.2.3.0 255.255.255.0"], ["dhcp-option DNS 1.1.1.1"]])
        v, e = optforms.parse_form({"o.keepalive": "10"}, opts)
        self.assertEqual(len(e), 1)
        v, e = optforms.parse_form({"o.keepalive": "10 60 70"}, opts)
        self.assertEqual(len(e), 1)
        v, e = optforms.parse_form({"o.port": "1\n2"}, opts)
        self.assertEqual(len(e), 1)
        v, e = optforms.parse_form({"o.port": "# only a comment"}, opts)
        self.assertEqual(len(e), 1)

    def test_form_cannot_inject_lines(self):
        opts = optforms.all_options()
        v, e = optforms.parse_form({"o.port": "1194\nup /bin/evil"}, opts)
        self.assertTrue(e)
        v, e = optforms.parse_form({"o.port": "1194\r"}, opts)
        self.assertTrue(e or v["port"] == [["1194"]])


if __name__ == "__main__":
    unittest.main()


class Round2OptionsTest(unittest.TestCase):
    def setUp(self):
        self.data = optforms.load_options()
        self.opts = optforms.all_options()

    def group(self, gid):
        return [o["name"] for g in self.data["groups"] if g["id"] == gid for o in g["options"]]

    def test_group_names_and_order(self):
        ids = [g["id"] for g in self.data["groups"]]
        self.assertEqual(ids[:3], ["network", "service", "identity"])
        titles = {g["id"]: g["title"] for g in self.data["groups"]}
        self.assertEqual(titles["service"], "Service")
        self.assertEqual(self.group("network")[:2], ["server", "server-ipv6"])
        self.assertEqual(self.group("service")[:2], ["port", "proto"])
        self.assertEqual(self.group("datapath")[:2], ["datapath", "workers"])

    def test_labels_and_defaults(self):
        for o in self.opts.values():
            self.assertTrue(o["label"], o["name"])
        self.assertEqual(self.opts["port"]["default"], "1194")
        self.assertEqual(self.opts["max-clients"]["default"], "1024")
        self.assertIsNone(self.opts["keepalive"]["default"])
        self.assertEqual(self.opts["server"]["label"], "IPv4 tunnel network")

    def test_tls_block_options(self):
        block = sorted(n for n, o in self.opts.items() if o["block"] == "tls")
        self.assertEqual(block, sorted(n for n in self.opts if n.startswith("tls-transport-")))
        self.assertIn("tls-transport-ws", block)

    def test_verb_choices(self):
        vals = [c[0] for c in self.opts["verb"]["choices"]]
        self.assertEqual(vals, ["", "0", "1", "2", "3", "4"])
        v, e = optforms.parse_form({"o.verb": ""}, self.opts)
        self.assertEqual((v, e), ({}, []))
        v, e = optforms.parse_form({"o.verb": "3"}, self.opts)
        self.assertEqual(v["verb"], [["3"]])

    def test_new_config_writes_dev_tun(self):
        vals = optforms.defaults("srv", "/etc/x")
        text = optforms.new_config(vals).render()
        self.assertIn("\ndev tun\n", text)
        self.assertNotIn("datapath", text)
        self.assertNotIn("tls-server", text)

    def test_tls_switch(self):
        v, e = optforms.parse_form({"o.proto": "udp", "v.tls": "on"}, self.opts)
        self.assertEqual(v["proto"], [["tls-server"]])
        v, e = optforms.parse_form({"o.proto": "tcp-server"}, self.opts)
        self.assertEqual(v["proto"], [["tcp-server"]])
        cfg = ovpnconf.Config.parse("proto tls4-server\n")
        self.assertTrue(optforms.tls_on(cfg))
        v, e = optforms.parse_form({"o.proto": "", "v.tls": "on"}, self.opts, cfg)
        self.assertEqual(v["proto"], [["tls4-server"]])
        v, e = optforms.parse_form({"o.proto": "udp"}, self.opts, cfg)
        self.assertEqual(v["proto"], [["udp"]])
        v, e = optforms.parse_form({"o.proto": ""}, self.opts, cfg)
        self.assertNotIn("proto", v)

    def test_dco_switch(self):
        v, e = optforms.parse_form({"v.dco": "on"}, self.opts)
        self.assertEqual(v["datapath"], [["dco"]])
        v, e = optforms.parse_form({}, self.opts)
        self.assertNotIn("datapath", v)
        for keep in ("udco", "auto", "userspace"):
            cfg = ovpnconf.Config.parse("datapath %s\ndco-socket /x\n" % keep)
            v, e = optforms.parse_form({}, self.opts, cfg)
            self.assertEqual(v["datapath"], [[keep]])
            cfg2 = ovpnconf.Config.parse(cfg.render())
            optforms.apply_values(cfg2, v, self.opts)
            self.assertEqual(cfg2.render(), cfg.render())
        cfg = ovpnconf.Config.parse("datapath dco\n")
        v, e = optforms.parse_form({}, self.opts, cfg)
        self.assertNotIn("datapath", v)

    def test_removed_options_stay_in_file(self):
        text = "dev tun\nccd-exclusive\npersist-tun\nbind\nmlock\ntls-server\ndisable-dco\nport 1\n"
        cfg = ovpnconf.Config.parse(text)
        v, e = optforms.parse_form({"o.port": "2"}, self.opts, cfg)
        optforms.apply_values(cfg, v, self.opts)
        self.assertEqual(cfg.render(), text.replace("port 1", "port 2"))


class Round3OptionsTest(unittest.TestCase):
    def setUp(self):
        self.data = optforms.load_options()
        self.opts = optforms.all_options()

    def test_not_applied_options_are_gone(self):
        for o in self.opts.values():
            self.assertNotEqual(o["status"], "not_applied", o["name"])
        for n in ("ping-exit", "mark", "mtu-disc", "capath", "x509-username-field",
                  "data-ciphers-fallback", "replay-window"):
            self.assertNotIn(n, self.opts)

    def test_removed_from_service_and_tls(self):
        for n in ("mode", "lport", "multihome", "ping-exit", "ncp-ciphers", "allow-compression"):
            self.assertNotIn(n, self.opts)

    def test_tun_mtu_default(self):
        self.assertEqual(self.opts["tun-mtu"]["default"], "1400")

    def test_accepts(self):
        self.assertEqual(self.opts["proto"]["accepts"], ["udp", "tcp-server", "tls-server"])
        self.assertEqual(self.opts["verify-client-cert"]["accepts"], ["require", "optional", "none"])
        self.assertEqual(self.opts["peer-keys-mode"]["accepts"], ["pin", "both", "either"])
        self.assertEqual(self.opts["pq-mode"]["accepts"], ["off", "prefer", "require"])
        self.assertEqual(self.opts["tls-version-min"]["accepts"], ["1.2", "1.3"])
        self.assertEqual(self.opts["remote-cert-tls"]["accepts"], ["server", "client"])
        self.assertEqual(self.opts["data-ciphers"]["accepts"], optforms.CIPHERS)
        self.assertEqual(self.opts["data-ciphers"]["virtual"], "ciphers")
        self.assertIsNone(self.opts["port"]["accepts"])

    def test_dropdowns_match_accepts(self):
        for n in ("proto", "verify-client-cert", "peer-keys-mode", "pq-mode", "tls-version-max",
                  "key-direction", "remote-cert-tls", "verb"):
            vals = [c[0] for c in self.opts[n]["choices"]]
            self.assertEqual(vals[0], "", n)
            self.assertTrue(set(vals[1:]) <= set(self.opts[n]["accepts"]) | {"0", "1", "2", "3", "4"}, n)
        self.assertEqual([c[0] for c in self.opts["pq-mode"]["choices"]], ["", "off", "prefer", "require"])
        self.assertEqual(self.opts["pq-mode"]["choices"][0][1], "Default (prefer)")

    def test_pq_level(self):
        o = self.opts["pq-level"]
        self.assertEqual(o["accepts"], ["default", "secure"])
        self.assertEqual([c[0] for c in o["choices"]], ["", "secure"])
        for text, want in (("", False), ("pq-level default\n", False), ("pq-level secure\n", True),
                           ("pq-level secure\npq-level default\n", False),
                           ("pq-level default\npq-level secure\n", True), ("# pq-level secure\n", False)):
            self.assertEqual(optforms.pq_secure(ovpnconf.Config.parse(text)), want, text)
        self.assertTrue(optforms.pq_secure({"pq-level": [["secure"]]}))

    def cipher_form(self, ticked, existing=None):
        form = {"v.cipher." + c: "on" for c in ticked}
        cfg = ovpnconf.Config.parse(existing) if existing is not None else None
        v, e = optforms.parse_form(form, self.opts, cfg)
        self.assertEqual(e, [])
        return v.get("data-ciphers")

    def test_ciphers_default_and_order(self):
        self.assertEqual(optforms.CIPHERS, ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"])
        self.assertEqual(self.opts["data-ciphers"]["default"], "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
        self.assertIsNone(self.cipher_form([]))
        self.assertEqual(self.cipher_form(["CHACHA20-POLY1305", "AES-256-GCM"]),
                         [["AES-256-GCM:CHACHA20-POLY1305"]])
        self.assertEqual(self.cipher_form(optforms.CIPHERS), [[":".join(optforms.CIPHERS)]])

    def test_ciphers_keep_existing_order(self):
        old = "data-ciphers CHACHA20-POLY1305:AES-256-GCM\n"
        self.assertEqual(self.cipher_form(["AES-256-GCM", "CHACHA20-POLY1305"], old),
                         [["CHACHA20-POLY1305:AES-256-GCM"]])
        self.assertEqual(self.cipher_form(["AES-256-GCM", "CHACHA20-POLY1305", "AES-128-GCM"], old),
                         [["CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM"]])
        self.assertEqual(self.cipher_form(["AES-128-GCM", "CHACHA20-POLY1305"], old),
                         [["CHACHA20-POLY1305:AES-128-GCM"]])
        self.assertIsNone(self.cipher_form([], old))
        v, _ = optforms.parse_form({}, self.opts, ovpnconf.Config.parse(old))
        cfg = ovpnconf.Config.parse(old)
        optforms.apply_values(cfg, v, self.opts)
        self.assertNotIn("data-ciphers", cfg.render())

    def test_ciphers_other_names_stay(self):
        old = "data-ciphers AES-256-GCM:AES-192-GCM\n"
        self.assertEqual(self.cipher_form(["AES-256-GCM"], old), [["AES-256-GCM:AES-192-GCM"]])
        self.assertEqual(self.cipher_form([], old), [["AES-192-GCM"]])

    def test_ciphers_unchanged_keeps_file(self):
        old = "data-ciphers aes-256-gcm:CHACHA20-POLY1305\nport 1\n"
        cfg = ovpnconf.Config.parse(old)
        v, _ = optforms.parse_form({"o.port": "1", "v.cipher.AES-256-GCM": "on",
                                    "v.cipher.CHACHA20-POLY1305": "on"}, self.opts, cfg)
        optforms.apply_values(cfg, v, self.opts)
        self.assertEqual(cfg.render(), old)

    def test_tls_switch_ignores_disabled_proto(self):
        v, _ = optforms.parse_form({"v.tls": "on"}, self.opts)
        self.assertEqual(v["proto"], [["tls-server"]])
        v, _ = optforms.parse_form({"v.tls": "on", "o.proto": "udp"}, self.opts)
        self.assertEqual(v["proto"], [["tls-server"]])


class MatchOptionsTest(unittest.TestCase):
    """The options blocked-serials and client-cert-match, and the rule rows of the form."""

    def setUp(self):
        self.opts = optforms.all_options()

    def rows(self, *rules, **extra):
        """A posted form with the rule rows. Each rule is (field, type, value)."""
        form = {"v.match": "1"}
        for n, (field, typ, value) in enumerate(rules):
            form["v.match.%d.field" % n] = field
            form["v.match.%d.type" % n] = typ
            form["v.match.%d.value" % n] = value
        form.update(extra)
        return form

    def written(self, form, old=""):
        cfg = ovpnconf.Config.parse(old)
        v, e = optforms.parse_form(form, self.opts, cfg)
        optforms.apply_values(cfg, v, self.opts)
        return cfg.render(), e

    def test_options_are_in_the_form_data(self):
        groups = {o["name"]: g["id"] for g in optforms.load_options()["groups"] for o in g["options"]}
        for name, label in (("blocked-serials", "Blocked certificate serials"),
                            ("client-cert-match", "Client certificate rules")):
            o = self.opts[name]
            self.assertEqual(groups[name], "identity")
            self.assertEqual(o["label"], label)
            self.assertEqual(o["applies"], "server")
            self.assertEqual(o["status"], "new")
            self.assertTrue(o["note"])
        self.assertTrue(self.opts["blocked-serials"]["path"])
        self.assertFalse(self.opts["blocked-serials"]["repeat"])
        self.assertIsNone(self.opts["blocked-serials"]["virtual"])
        self.assertEqual((self.opts["blocked-serials"]["min"], self.opts["blocked-serials"]["max"]), (1, 1))
        cm = self.opts["client-cert-match"]
        self.assertTrue(cm["repeat"])
        self.assertEqual(cm["virtual"], "match")
        self.assertEqual((cm["min"], cm["max"]), (3, 3))

    def test_new_servers_do_not_get_the_options(self):
        d = optforms.defaults("srv", "/etc/x")
        self.assertNotIn("blocked-serials", d)
        self.assertNotIn("client-cert-match", d)

    def test_blocked_serials_is_a_plain_path(self):
        v, e = optforms.parse_form({"o.blocked-serials": "/etc/noirvpn/blocked.txt"}, self.opts)
        self.assertEqual((v, e), ({"blocked-serials": [["/etc/noirvpn/blocked.txt"]]}, []))
        v, e = optforms.parse_form({"o.blocked-serials": "/a b/blocked.txt"}, self.opts)
        self.assertEqual(len(e), 1)
        v, e = optforms.parse_form({"o.blocked-serials": '"/a b/blocked.txt"'}, self.opts)
        self.assertEqual(v["blocked-serials"], [["/a b/blocked.txt"]])
        text, e = self.written({"o.blocked-serials": '"/a b/blocked.txt"', "o.port": "1"}, "port 1\n")
        self.assertEqual(text, 'port 1\nblocked-serials "/a b/blocked.txt"\n')
        text, e = self.written({"o.blocked-serials": "", "o.port": "1"}, "blocked-serials /x\nport 1\n")
        self.assertEqual(text, "port 1\n")

    def test_rows_make_lines_in_order(self):
        form = self.rows(("ou", "exact", "Staff"), ("san-dns", "domain", "example.com"), ("cn", "exact", "Ann"))
        v, e = optforms.parse_form(form, self.opts)
        self.assertEqual(e, [])
        self.assertEqual(v["client-cert-match"], [["ou", "exact", "Staff"],
                                                 ["san-dns", "domain", "example.com"], ["cn", "exact", "Ann"]])
        form["o.port"] = "1"
        text, _ = self.written(form, "port 1\n")
        self.assertEqual(text, "port 1\nclient-cert-match ou exact Staff\n"
                               "client-cert-match san-dns domain example.com\nclient-cert-match cn exact Ann\n")

    def test_rows_are_ordered_by_their_number(self):
        form = {"v.match": "1"}
        for n, value in ((10, "ten"), (2, "two"), (9, "nine")):
            form.update({"v.match.%d.field" % n: "cn", "v.match.%d.type" % n: "exact", "v.match.%d.value" % n: value})
        v, e = optforms.parse_form(form, self.opts)
        self.assertEqual([r[2] for r in v["client-cert-match"]], ["two", "nine", "ten"])

    def test_every_field_and_type(self):
        for field, types in optforms.MATCH_ALLOWED.items():
            for typ in ("exact", "domain"):
                v, e = optforms.parse_form(self.rows((field, typ, "x.example")), self.opts)
                if typ in types:
                    self.assertEqual((v["client-cert-match"], e), ([[field, typ, "x.example"]], []), (field, typ))
                else:
                    self.assertEqual(len(e), 1, (field, typ))
                    self.assertIn("does not fit %s" % field, e[0])
        self.assertEqual(sorted(optforms.MATCH_ALLOWED), sorted(f for f, _ in optforms.MATCH_FIELDS))

    def test_value_with_spaces_is_quoted(self):
        text, e = self.written(self.rows(("ou", "exact", "Sales Dept"), ("o", "exact", 'Acme "Co" #1')), "")
        self.assertEqual(e, [])
        self.assertEqual(text, 'client-cert-match ou exact "Sales Dept"\n'
                               'client-cert-match o exact "Acme \\"Co\\" #1"\n')
        cfg = ovpnconf.Config.parse(text)
        self.assertEqual(cfg.get("client-cert-match"), [["ou", "exact", "Sales Dept"], ["o", "exact", 'Acme "Co" #1']])
        text, _ = self.written(self.rows(("cn", "exact", "#x")), "")
        self.assertEqual(ovpnconf.Config.parse(text).get("client-cert-match"), [["cn", "exact", "#x"]])

    def test_value_is_trimmed_and_domain_is_left_as_typed(self):
        v, e = optforms.parse_form(self.rows(("cn", "exact", "  Ann  "), ("san-dns", "domain", ".example.com"),
                                             ("san-email", "domain", "@example.com")), self.opts)
        self.assertEqual(e, [])
        self.assertEqual([r[2] for r in v["client-cert-match"]], ["Ann", ".example.com", "@example.com"])

    def test_bad_rows_are_errors(self):
        cases = [
            (("dns", "exact", "x"), "unknown field 'dns'; use cn, ou, o, san-dns, san-email, san-upn, san-uri"),
            (("", "exact", "x"), "unknown field ''"),
            (("cn", "prefix", "x"), "unknown type 'prefix'; use exact or domain"),
            (("cn", "", "x"), "unknown type ''"),
            (("ou", "domain", "x"), "the type domain does not fit ou; use exact"),
            (("o", "domain", "x"), "does not fit o"),
            (("san-uri", "domain", "x"), "does not fit san-uri"),
            (("cn", "domain", "."), "the value is empty after the leading '.'"),
            (("san-dns", "domain", "@"), "the value is empty after the leading '@'"),
            (("cn", "exact", "a\x00b"), "control character"),
            (("cn", "exact", "a\nb"), "control character"),
            (("cn", "exact", "a\x1bb"), "control character"),
        ]
        for rule, why in cases:
            v, e = optforms.parse_form(self.rows(rule), self.opts)
            self.assertEqual(len(e), 1, rule)
            self.assertTrue(e[0].startswith("client-cert-match: rule 1: "), e)
            self.assertIn(why, e[0], rule)

    def test_a_line_break_cannot_add_a_line(self):
        form = self.rows(("cn", "exact", "x\nport 1\nup /bin/evil"))
        v, e = optforms.parse_form(form, self.opts)
        self.assertTrue(e)
        v, e = optforms.parse_form({"v.match": "1", "v.match.0.raw": "cn exact x\nup /bin/evil"}, self.opts)
        self.assertTrue(e)
        v, e = optforms.parse_form({"v.match": "1", "v.match.0.raw": 'cn exact "x\nup /bin/evil"'}, self.opts)
        self.assertTrue(e)

    def test_blank_rows_are_ignored(self):
        form = self.rows(("cn", "exact", ""), ("ou", "exact", "Staff"), ("san-dns", "domain", "   "))
        v, e = optforms.parse_form(form, self.opts)
        self.assertEqual((v["client-cert-match"], e), ([["ou", "exact", "Staff"]], []))
        v, e = optforms.parse_form(self.rows(("cn", "exact", "")), self.opts)
        self.assertEqual((v, e), ({}, []))

    def test_the_size_limits(self):
        v, e = optforms.parse_form(self.rows(*[("cn", "exact", "n%d" % i) for i in range(32)]), self.opts)
        self.assertEqual((len(v["client-cert-match"]), e), (32, []))
        v, e = optforms.parse_form(self.rows(*[("cn", "exact", "n%d" % i) for i in range(33)]), self.opts)
        self.assertEqual(e, ["client-cert-match: at most 32 rules, got 33"])
        v, e = optforms.parse_form(self.rows(("cn", "exact", "a" * 255)), self.opts)
        self.assertEqual(e, [])
        v, e = optforms.parse_form(self.rows(("cn", "exact", "a" * 256)), self.opts)
        self.assertEqual(len(e), 1)
        self.assertIn("longer than 255 bytes", e[0])
        # the limit is in bytes: 128 characters of 2 bytes are 256 bytes
        v, e = optforms.parse_form(self.rows(("cn", "exact", "é" * 128)), self.opts)
        self.assertEqual(len(e), 1)
        v, e = optforms.parse_form(self.rows(("cn", "exact", "é" * 127)), self.opts)
        self.assertEqual(e, [])
        # a blank row does not count towards the limit
        rules = [("cn", "exact", "n%d" % i) for i in range(32)] + [("cn", "exact", "")]
        v, e = optforms.parse_form(self.rows(*rules), self.opts)
        self.assertEqual(e, [])

    def test_all_errors_are_listed(self):
        v, e = optforms.parse_form(self.rows(("x", "exact", "a"), ("cn", "exact", "ok"), ("ou", "domain", "b")), self.opts)
        self.assertEqual(len(e), 2)
        self.assertIn("rule 1:", e[0])
        self.assertIn("rule 3:", e[1])
        # the rows come back as typed, for the form to show again
        self.assertEqual(v["client-cert-match"], [["x", "exact", "a"], ["cn", "exact", "ok"], ["ou", "domain", "b"]])

    def test_existing_lines_stay(self):
        old = ("# the server\nport 1194\nclient-cert-match ou exact Staff\nverb 3\n"
               "client-cert-match san-dns domain vpn.example.com\n# end\nclient-cert-match cn exact \"Ann Lee\"\n")
        cfg = ovpnconf.Config.parse(old)
        form = {"o.port": "1194", "o.verb": "3"}
        rows = optforms.match_rows(cfg.get("client-cert-match"))
        form["v.match"] = "1"
        for n, r in enumerate(rows):
            form.update({"v.match.%d.field" % n: r["field"], "v.match.%d.type" % n: r["type"],
                         "v.match.%d.value" % n: r["value"]})
        # one blank row, as the page has
        form.update({"v.match.3.field": "cn", "v.match.3.type": "exact", "v.match.3.value": ""})
        text, e = self.written(form, old)
        self.assertEqual(e, [])
        self.assertEqual(text, old)

    def test_change_one_rule_and_keep_the_rest(self):
        old = "port 1\n# note\nclient-cert-match ou exact Staff\nclient-cert-match cn exact Ann\nverb 2\n"
        text, e = self.written(self.rows(("ou", "exact", "Staff"), ("cn", "exact", "Bob"), ("o", "exact", "Acme"),
                                         **{"o.port": "1", "o.verb": "2"}), old)
        self.assertEqual(e, [])
        self.assertEqual(text, "port 1\n# note\nclient-cert-match ou exact Staff\nclient-cert-match cn exact Bob\n"
                               "client-cert-match o exact Acme\nverb 2\n")

    def test_remove_all_rows_removes_the_lines(self):
        old = "port 1\nclient-cert-match ou exact Staff\nclient-cert-match cn exact Ann\n"
        text, e = self.written({"v.match": "1", "o.port": "1"}, old)
        self.assertEqual((text, e), ("port 1\n", []))
        # all values blank
        text, e = self.written(self.rows(("cn", "exact", ""), ("ou", "exact", ""), **{"o.port": "1"}), old)
        self.assertEqual((text, e), ("port 1\n", []))

    def test_a_form_without_the_editor_keeps_the_lines(self):
        old = "port 1\nclient-cert-match ou exact Staff\nclient-cert-match cn exact Ann\n"
        text, e = self.written({"o.port": "2"}, old)
        self.assertEqual((text, e), (old.replace("port 1", "port 2"), []))
        # a new server has no lines
        v, e = optforms.parse_form({"o.port": "2"}, self.opts)
        self.assertNotIn("client-cert-match", v)

    def test_the_plain_field_is_not_used(self):
        old = "client-cert-match ou exact Staff\n"
        text, e = self.written({"o.client-cert-match": "cn exact Evil\nou exact Evil2"}, old)
        self.assertEqual((text, e), (old, []))
        text, e = self.written(self.rows(("cn", "exact", "Ann"), **{"o.client-cert-match": "cn exact Evil"}), old)
        self.assertEqual((text, e), ("client-cert-match cn exact Ann\n", []))

    def test_rows_of_a_config(self):
        rows = optforms.match_rows([["cn", "exact", "Ann"], ["a", "b"], ["x", "y", "z"], []])
        self.assertEqual(rows[0], {"field": "cn", "type": "exact", "value": "Ann", "raw": None})
        self.assertEqual(rows[1]["raw"], "a b")
        self.assertEqual(rows[2], {"field": "x", "type": "y", "value": "z", "raw": None})
        self.assertEqual(rows[3]["raw"], "")
        self.assertEqual(optforms.match_rows(None), [])
        self.assertEqual(optforms.match_rows([["a", "b", "c", "d e"]])[0]["raw"], 'a b c "d e"')

    def test_lines_that_the_form_cannot_show_are_kept_or_refused(self):
        # a line with a wrong number of arguments is a raw row: it comes back as typed text
        for raw in ("cn exact", "cn exact a b"):
            v, e = optforms.parse_form({"v.match": "1", "v.match.0.raw": raw}, self.opts)
            self.assertEqual(len(e), 1, raw)
            self.assertIn("needs FIELD TYPE VALUE", e[0])
        v, e = optforms.parse_form({"v.match": "1", "v.match.0.raw": 'cn exact "x'}, self.opts)
        self.assertEqual(len(e), 1)
        # the user fixes the line in the raw row
        v, e = optforms.parse_form({"v.match": "1", "v.match.0.raw": 'cn exact "Ann Lee"'}, self.opts)
        self.assertEqual((v["client-cert-match"], e), ([["cn", "exact", "Ann Lee"]], []))
        # a user clears it: the line goes
        v, e = optforms.parse_form({"v.match": "1", "v.match.0.raw": "  "}, self.opts)
        self.assertEqual((v, e), ({}, []))
        # a raw row with three arguments gets the same checks as a normal row
        v, e = optforms.parse_form({"v.match": "1", "v.match.0.raw": "ou domain x"}, self.opts)
        self.assertEqual(len(e), 1)
        v, e = optforms.parse_form({"v.match": "1", "v.match.0.raw": 'cn exact ""'}, self.opts)
        self.assertEqual(len(e), 1)
        self.assertIn("the value is empty", e[0])

    def test_odd_lines_make_an_error_and_are_not_dropped(self):
        old = "client-cert-match dns exact x\nclient-cert-match ou domain y\n"
        cfg = ovpnconf.Config.parse(old)
        rows = optforms.match_rows(cfg.get("client-cert-match"))
        form = {"v.match": "1"}
        for n, r in enumerate(rows):
            form.update({"v.match.%d.field" % n: r["field"], "v.match.%d.type" % n: r["type"],
                         "v.match.%d.value" % n: r["value"]})
        v, e = optforms.parse_form(form, self.opts, cfg)
        self.assertEqual(len(e), 2)
        self.assertEqual(v["client-cert-match"], [["dns", "exact", "x"], ["ou", "domain", "y"]])

    def test_new_config_writes_the_rules(self):
        vals = optforms.defaults("srv", "/etc/x")
        vals["client-cert-match"] = [["cn", "exact", "Ann Lee"]]
        vals["blocked-serials"] = [["/etc/x/blocked.txt"]]
        text = optforms.new_config(vals).render()
        self.assertIn('\nclient-cert-match cn exact "Ann Lee"\n', text)
        self.assertIn("\nblocked-serials /etc/x/blocked.txt\n", text)
        self.assertEqual(ovpnconf.Config.parse(text).get("client-cert-match"), [["cn", "exact", "Ann Lee"]])
