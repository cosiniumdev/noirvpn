# Using FIPS mode

FIPS mode routes all tunnel cryptography through the validated OpenSSL FIPS provider and rejects any configuration option or algorithm that the provider does not approve. This guide shows you how to prepare your system, enable and verify FIPS mode, understand what changes on the wire, and resolve common startup or peer issues.

## Before you start

Make sure your environment meets these requirements before turning on FIPS mode:

- **A compatible `noirvpn` build**: You need a build compiled with OpenSSL 3 and dynamically linked to the shared crypto library. Static builds and AWS-LC builds cannot load the OpenSSL FIPS provider.
- **The OpenSSL FIPS provider (`fips.so`)**: Installed and configured with `openssl fipsinstall`:

```sh
openssl fipsinstall -module fips.so -out fipsmodule.cnf -pedantic
```

- **An OpenSSL configuration that activates the provider**: Include `fipsmodule.cnf`, load the `fips` and `base` providers, and set `default_properties = fips=yes`:

```ini
openssl_conf = openssl_init
.include /etc/ssl/fipsmodule.cnf

[openssl_init]
alg_section = algorithm_sect
providers = provider_sect

[algorithm_sect]
default_properties = fips=yes

[provider_sect]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1
```

## Enable FIPS mode

You can enable FIPS mode in either of two ways:

- **Use your system OpenSSL configuration**: Set `default_properties = fips=yes` as shown above. `noirvpn` detects this setting automatically when it starts.
- **Require it with an environment variable**: Set `NOIRVPN_FIPS=1` before starting `noirvpn`. This makes FIPS mode mandatory—if your OpenSSL configuration does not activate the FIPS provider, `noirvpn` refuses to start instead of falling back to the default provider.

### What `noirvpn` checks at startup

Before reading any keys, `noirvpn` runs three checks to confirm the FIPS provider is active:

1. The crypto library's default properties include `fips=yes`.
2. `AES-256-GCM` is served by the provider named `fips`.
3. The `fips` provider reports its version.

If any check fails, `noirvpn` prints the reason and exits with code `78`. It never falls back to another provider. Static builds cannot load dynamic provider modules, so they fail these checks as well.


## How FIPS mode changes behavior

You do not need to add new lines to an existing configuration to run in FIPS mode. When FIPS mode is active, `noirvpn` automatically tightens the control channel, switches the data channel to the `epoch-fips` format, and restricts algorithms to those approved by the FIPS provider:

| Area | Behavior in FIPS mode |
|---|---|
| Control channel | Uses TLS 1.3 with `TLS_AES_256_GCM_SHA384` and requires hybrid post-quantum key exchange (`pq-mode require`: `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, or `X25519MLKEM768`). |
| Certificates | Accepts any key type approved by the FIPS provider: ML-DSA, ECDSA (P-256, P-384, P-521), RSA (2048 bits or larger), and Ed25519. If your config sets `pq-level secure`, its stricter rules still apply (ML-DSA-87 keys and `SecP384r1MLKEM1024` only). |
| Data channel | Uses `AES-256-GCM` only, in the `epoch-fips` packet format (see below). |
| Data keys | Derived from the TLS key exporter, then expanded per epoch with KBKDF using HMAC-SHA-384. |
| Data path | Runs in the `noirvpn` userspace process. If your config sets `datapath dco`, `udco`, or `auto`, `noirvpn` logs a warning and switches to `datapath userspace`. |
| AES-GCM | Always handled by the OpenSSL crypto library. Any custom AES-GCM accelerator included in a build stays off. |
| `tls-auth`, `tls-crypt`, `tls-crypt-v2` | Work as usual, using HMAC and AES-256-CTR from the FIPS provider. |
| `auth-token` | Uses HMAC-SHA-256 and random data from the FIPS provider. |
| `peer-passwords` | Requires each entry to have a salt of at least 16 bytes and at least 1,000 iterations. Entries below these limits are skipped with a warning. |
| Encrypted private keys | Supports PKCS#8 keys (`-----BEGIN ENCRYPTED PRIVATE KEY-----`). Legacy PEM encryption (`Proc-Type: 4,ENCRYPTED`) relies on MD5 and is rejected. See [Encrypted private key is rejected](#encrypted-private-key-is-rejected) to convert existing keys. |
| Key exchange groups and cipher suites | Automatically strips unapproved entries (such as `X25519`, `X448`, or `TLS_CHACHA20_POLY1305_SHA256`) while keeping the order of the rest. If no approved entries remain, `noirvpn` rejects the list. |

> **Tip**: List the NIST hybrid groups (`SecP384r1MLKEM1024` and `SecP256r1MLKEM768`) first in `tls-groups`. They follow CNSA 2.0, whereas the X25519 half of `X25519MLKEM768` is outside the FIPS module's approved algorithms.

### Options that prevent startup

Some configuration options directly conflict with FIPS mode and cause `noirvpn` to exit with an error at startup:

| Option | Why it fails and how to fix it |
|---|---|
| `data-ciphers` naming `CHACHA20-POLY1305` or `AES-128-GCM` | FIPS mode allows only `AES-256-GCM`. Remove unapproved ciphers, or prefix an optional cipher with `?` (for example, `?CHACHA20-POLY1305`) so `noirvpn` skips it in FIPS mode. `DEFAULT` is automatically narrowed to `AES-256-GCM`. |
| `tls-version-max 1.2` | FIPS mode requires TLS 1.3. Remove this option or set it to `1.3`. |
| `pq-mode off`, or `tls-groups` without a hybrid group | FIPS mode requires hybrid post-quantum key exchange. Remove `pq-mode off` and make sure `tls-groups` includes at least one of `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, or `X25519MLKEM768`. |

## The `epoch-fips` packet format

In FIPS mode, `noirvpn` uses a data-channel format called `epoch-fips`. It builds on the OpenVPN 2.7 epoch format with two FIPS-specific changes:

- **Module-generated nonces**: The crypto library builds each AES-GCM nonce from a 4-byte per-epoch salt and an 8-byte counter, with the counter sent on the wire.
- **FIPS key derivation**: Keys for each epoch are derived using KBKDF (SP 800-108) with HMAC-SHA-384.

Each packet adds 30 bytes of overhead (compared to 24 bytes in the baseline format and 28 bytes in the standard epoch format). MSS clamping and MTU warnings automatically account for this overhead. A new epoch starts automatically after 2^32 packets or when the AES-GCM usage limit is reached, with no extra message to the peer.

### Connect from a non-FIPS peer using `data-format fips`

If you need a non-FIPS `noirvpn` peer to connect to a FIPS-mode peer, add `data-format fips` to the non-FIPS peer's configuration. That peer will use `AES-256-GCM`, the `epoch-fips` format, and the userspace data path, while keeping its other settings and the default crypto provider.

A profile with `data-format fips` always runs its data path inside the `noirvpn` process—including in the desktop service. It never uses a kernel or `udco` data path, and logs one line confirming this at startup.

## Peer compatibility

Both ends of the tunnel must run `noirvpn` with `epoch-fips` support. Stock OpenVPN clients and servers cannot connect to a `noirvpn` peer in FIPS mode.

| Server | Client | Result |
|---|---|---|
| FIPS mode | `noirvpn` in FIPS mode, or with `data-format fips` | Connects. |
| FIPS mode | `noirvpn` without `epoch-fips`, or OpenVPN | Server refuses the client. The client logs: `"Data channel negotiation failed (the server is in FIPS mode and needs the aead-epoch-fips data format of noirvpn; it is on with FIPS mode or data-format fips)"`. |
| `noirvpn` (any mode) | `noirvpn` in FIPS mode | Connects using `epoch-fips` when the server supports the format and selects `AES-256-GCM`. |
| OpenVPN, or `noirvpn` without `epoch-fips` | `noirvpn` in FIPS mode | Client stops and logs: `"the server did not select the aead-epoch-fips data format with AES-256-GCM"`. |

## Verify FIPS mode

Use any of these checks to confirm that FIPS mode is active:

- **Check the binary and provider**: Run `noirvpn --version`. It prints either `FIPS mode: on (provider fips 3.5.9, crypto library 3.5.10, ...)` or `FIPS mode: off`.
- **Validate your configuration before starting**: Run `noirvpn --check-config`. It prints the same FIPS status line and reports any [options that prevent startup](#options-that-prevent-startup).
- **Inspect the startup log**: Look for a line showing the active provider and how FIPS mode was required:

```text
FIPS mode: on; it uses the validated OpenSSL FIPS provider (fips 3.5.9, crypto library 3.5.10, required by NOIRVPN_FIPS=1)
```

- **Query a running tunnel**: Run `noirvpnctl status`. The control bus response reports `epoch-fips` as the session's `data_format` and includes a `fips` object:

| Field | Meaning |
|---|---|
| `required` | Whether the environment or build requires FIPS mode. |
| `active` | Whether FIPS mode is active and all startup checks passed. |
| `provider` | The provider supplying `AES-256-GCM`: `fips` when active, otherwise `default`. |
| `module_version` | The version reported by the FIPS provider, or `null` when inactive. |
| `library_version` | The version of the OpenSSL crypto library. |

## Troubleshooting

### `noirvpn` fails to start with exit code 78

**Problem**: `noirvpn` exits immediately with status `78` before bringing up the tunnel.

**Solution**:
1. Confirm you are running a dynamically linked OpenSSL 3 build (not a static build or an AWS-LC build).
2. Check that `fips.so` was installed with `openssl fipsinstall` and that your OpenSSL configuration includes `fipsmodule.cnf` and sets `default_properties = fips=yes`.
3. Run `noirvpn --version` to verify that the `fips` provider loads and reports a version.

### Encrypted private key is rejected

**Problem**: `noirvpn` refuses to load an encrypted private key when FIPS mode is enabled.

**Solution**: Legacy PEM encryption (`Proc-Type: 4,ENCRYPTED`) relies on MD5, which the FIPS provider does not approve. Convert the key to PKCS#8 format:

```sh
openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -in OLD.key -out NEW.key
```

Update your configuration to reference `NEW.key`.

### Peer fails to connect with an `aead-epoch-fips` error

**Problem**: A client or server disconnects during data-channel negotiation with an error mentioning `aead-epoch-fips`.

**Solution**:
- If the remote peer runs `noirvpn` without FIPS mode enabled, add `data-format fips` to its configuration (and ensure the server allows `AES-256-GCM`).
- If the remote peer runs an older `noirvpn` version that does not support `epoch-fips`, upgrade it.
- If the remote peer runs stock OpenVPN, migrate it to `noirvpn`—stock OpenVPN does not support `epoch-fips`.

## Run the FIPS test suite

To run the test suite against a local OpenSSL FIPS provider, pass the directory containing `fips.so` in `FIPS_MODULES`:

```sh
make test-fips FIPS_MODULES=DIR
```

`build/fips-conf.sh` writes the generated OpenSSL configuration to `out/fips/`. Tests covering behaviors that FIPS mode intentionally rejects log `"skipped in FIPS mode"` and pass.

## Related documentation

- [Client](client.md)
- [Server](server.md)
- [Management interface](management.md)
- [Option reference](options.md)
