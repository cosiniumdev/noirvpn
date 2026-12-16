#!/bin/sh
# SPDX-FileCopyrightText: 2026 Cosinium
# SPDX-License-Identifier: Apache-2.0

# Writes the OpenSSL configuration of `make test-fips` (docs/fips.md):
#
#   build/fips-conf.sh MODULE_DIR OUT_DIR
#
# MODULE_DIR holds fips.so. OUT_DIR gets fipsmodule.cnf (from
# `openssl fipsinstall -pedantic`) and openssl.cnf, which loads only the fips and
# base providers and sets the default property fips=yes. The `openssl` command
# on the PATH must use a crypto library that can load this module.
set -eu

if [ $# -ne 2 ]; then
	sed -n '5,13p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
fi
mod=$(cd "$1" && pwd -P)
mkdir -p "$2"
out=$(cd "$2" && pwd -P)
if [ ! -f "$mod/fips.so" ]; then
	echo "fips-conf: $mod/fips.so does not exist" >&2
	exit 1
fi
if ! openssl fipsinstall -module "$mod/fips.so" -out "$out/fipsmodule.cnf.new" -pedantic >"$out/fipsinstall.log" 2>&1; then
	echo "fips-conf: openssl fipsinstall failed, see $out/fipsinstall.log" >&2
	exit 1
fi
mv -f "$out/fipsmodule.cnf.new" "$out/fipsmodule.cnf"
cat >"$out/openssl.cnf" <<CNF
config_diagnostics = 1
openssl_conf = openssl_init

.include $out/fipsmodule.cnf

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
CNF
echo "fips-conf: $out/openssl.cnf"
