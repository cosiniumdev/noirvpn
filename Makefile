# SPDX-FileCopyrightText: 2026 Cosinium
# SPDX-License-Identifier: Apache-2.0

ODIN      ?= odin
COLL      := -collection:noir=$(CURDIR)
TESTFLAGS ?= -vet -strict-style
TESTOUT   := out/test
# The CPU level of the build: x86-64-v3 on amd64. NOIR_MICROARCH selects
# another level (see build/microarch.sh).
ARCHFLAGS := $(shell build/microarch.sh)

# macOS: nng 1.x is built by build/macos-nng.sh into out/macos/nng (Homebrew has
# only nng 2.x) and bus/nng links that file by its path. OpenSSL comes from Homebrew.
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
TEST_DEPS := macos-nng
BREW_LIB  := $(shell brew --prefix 2>/dev/null || echo /opt/homebrew)/lib
LINKFLAGS ?= -extra-linker-flags:"-L$(BREW_LIB)"
# noirvpn-hook starts commands with fork and execve system calls: Linux only.
# The tests of platform/cpu are for Linux on amd64 only.
NOT_ON_THIS_OS := cmd/noirvpn-hook/ platform/cpu/
endif

# Windows (MSYS2 UCRT64 shell): OpenSSL links through the import libraries of
# build/windows-openssl.sh; the test programs find the DLLs on the PATH
# (out/windows/lib). The bus uses named pipes there, so bus/nng is not built.
ifneq ($(filter MINGW% MSYS% CYGWIN%,$(UNAME_S)),)
TEST_DEPS := windows-openssl
export PATH := $(CURDIR)/out/windows/lib:$(PATH)
LINKFLAGS ?= -extra-linker-flags:"/LIBPATH:$(shell cygpath -w '$(CURDIR)/out/windows/lib')"
NOT_ON_THIS_OS := bus/nng/ cmd/noirvpn-hook/ platform/cpu/
endif

# The tests of platform/cpu exist on amd64 only.
ifeq ($(filter x86_64 amd64,$(shell uname -m)),)
NOT_ON_THIS_OS += platform/cpu/
endif

# Every directory below these roots that has a *_test.odin file. A top-level
# folder with a test.mk can add roots to TEST_ROOTS, and targets that `make test`
# runs after the packages to TEST_EXTRA.
TEST_ROOTS := proto platform bus server client engine cmd
TEST_EXTRA :=
.DEFAULT_GOAL := test
-include $(wildcard */test.mk)
TEST_PKGS := $(filter-out $(NOT_ON_THIS_OS),$(sort $(dir $(shell find $(TEST_ROOTS) -name '*_test.odin' 2>/dev/null))))

# Test binaries go under out/ (gitignored), so a killed run leaves nothing in
# the repo root.
.PHONY: test
test: $(TEST_DEPS)
ifdef PKG
	@mkdir -p $(TESTOUT)
	$(ODIN) test $(PKG) $(COLL) $(TESTFLAGS) $(ARCHFLAGS) $(LINKFLAGS) -out:$(TESTOUT)/$(subst /,_,$(patsubst %/,%,$(PKG))).bin
else
	@mkdir -p $(TESTOUT); set -e; for p in $(TEST_PKGS); do echo "== $$p"; \
		$(ODIN) test $$p $(COLL) $(TESTFLAGS) $(ARCHFLAGS) $(LINKFLAGS) -out:$(TESTOUT)/$$(echo $${p%/} | tr / _).bin; done
ifneq ($(TEST_EXTRA),)
	@$(MAKE) --no-print-directory $(TEST_EXTRA)
endif
endif

# The tests in FIPS mode (docs/fips.md). FIPS_MODULES is the folder of fips.so;
# build/fips-conf.sh writes the configuration to out/fips/, or FIPS_CONF names
# one. The test programs must link the shared crypto library. A test of what
# FIPS mode refuses logs "skipped in FIPS mode" and passes. PKG= runs one package.
FIPS_MODULES ?=
FIPS_CONF    ?=
.PHONY: test-fips
test-fips:
ifeq ($(FIPS_CONF),)
	@test -n "$(FIPS_MODULES)" || { echo "test-fips: set FIPS_MODULES to the folder of fips.so, or FIPS_CONF (docs/fips.md)" >&2; exit 2; }
	@build/fips-conf.sh "$(FIPS_MODULES)" out/fips
	@OPENSSL_CONF=$(CURDIR)/out/fips/openssl.cnf OPENSSL_MODULES=$(abspath $(FIPS_MODULES)) NOIRVPN_FIPS=1 \
		$(MAKE) --no-print-directory test TESTOUT=out/test-fips TEST_EXTRA=
else
	@OPENSSL_CONF=$(abspath $(FIPS_CONF)) $(if $(FIPS_MODULES),OPENSSL_MODULES=$(abspath $(FIPS_MODULES))) NOIRVPN_FIPS=1 \
		$(MAKE) --no-print-directory test TESTOUT=out/test-fips TEST_EXTRA=
endif

# The option reference of the user documentation, from the option table.
.PHONY: docs
docs:
	@mkdir -p out
	$(ODIN) run build/gen-options-doc $(COLL) -out:out/gen-options-doc > docs/options.md

# The programs of this system, with libraries and licence texts, in
# dist/<os>-<arch>/ (see build/README.md). DIST_FLAGS=--static on Linux.
.PHONY: dist
dist:
	build/dist.sh $(DIST_FLAGS)

# macOS: the static nng 1.x that the programs link (see build/macos-nng.sh).
.PHONY: macos-nng
macos-nng:
	build/macos-nng.sh

# Windows: the MSVC import libraries of the OpenSSL DLLs (see
# build/windows-openssl.sh).
.PHONY: windows-openssl
windows-openssl:
	build/windows-openssl.sh out/windows/lib

# The Windows installer from dist/windows-amd64/, in dist/ (see build/README.md).
.PHONY: msi
msi:
	build/msi.sh
