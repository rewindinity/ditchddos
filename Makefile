PREFIX  ?= /usr/local
SBINDIR ?= $(PREFIX)/sbin
CONFDIR ?= /etc/ditchddos

# Empty in a source checkout; 1 inside an archive produced by `make package`.
PREBUILT        := $(if $(wildcard ditchddos-l3/src),,1)
L3_INSTALL_ARGS := $(if $(PREBUILT),NOBUILD=1)
L7_INSTALL_ARGS := $(if $(PREBUILT),NOBUILD=1 BIN=ditchddos)

ifeq ($(PREBUILT),1)
all:
	@echo "Prebuilt DitchDDoS $(shell cat VERSION 2>/dev/null). Run as root:"
	@echo "  make install       both layers: the XDP filter and the L7 backend"
	@echo "  make install-l7    only L7, for a host without XDP"
	@echo "  make install-l3    only the XDP filter"
	@echo "  make uninstall     removes the binaries and units, keeps /etc/ditchddos"
else
all: build-l3 build-l7

build-l3:
	$(MAKE) -C ditchddos-l3 PREFIX=$(PREFIX)

build-l7:
	$(MAKE) -C ditchddos-l7 PREFIX=$(PREFIX)

clean:
	$(MAKE) -C ditchddos-l3 clean
	$(MAKE) -C ditchddos-l7 clean
endif

install: install-l3 install-l7

install-l3:
	$(MAKE) -C ditchddos-l3 install PREFIX=$(PREFIX) CONFDIR=$(CONFDIR) $(L3_INSTALL_ARGS)
	$(MAKE) install-emergency

install-l7:
	$(MAKE) -C ditchddos-l7 install PREFIX=$(PREFIX) CONFDIR=$(CONFDIR) $(L7_INSTALL_ARGS)
	$(MAKE) install-emergency

# The console switch that turns all filtering off; see scripts/ditchddos-emergency.
install-emergency:
	install -d $(DESTDIR)$(SBINDIR)
	sed -e 's|@BINDIR@|$(PREFIX)/bin|g' -e 's|@CONFDIR@|$(CONFDIR)|g' scripts/ditchddos-emergency \
		>$(DESTDIR)$(SBINDIR)/ditchddos-emergency
	chmod 755 $(DESTDIR)$(SBINDIR)/ditchddos-emergency
	ln -sf ditchddos-emergency $(DESTDIR)$(SBINDIR)/ditchddos-off
	ln -sf ditchddos-emergency $(DESTDIR)$(SBINDIR)/ditchddos-on

uninstall:
	$(MAKE) -C ditchddos-l7 uninstall PREFIX=$(PREFIX)
	$(MAKE) -C ditchddos-l3 uninstall PREFIX=$(PREFIX)
	rm -f $(DESTDIR)$(SBINDIR)/ditchddos-emergency $(DESTDIR)$(SBINDIR)/ditchddos-off \
		$(DESTDIR)$(SBINDIR)/ditchddos-on

ifeq ($(PREBUILT),)
PYTHON ?= python3

# Regenerates .agent/signatures.md and .agent/schema_summary.md.
map:
	$(PYTHON) .agent/update_map.py

# The tracked sources as they are in the working tree, without build output, to build on the target.
dist:
	git ls-files -z | tar --null -T - --transform 's,^,ditchddos/,' -czf ditchddos-src.tar.gz
	@echo "ditchddos-src.tar.gz: unpack on the target, then follow ditchddos-l7/README.md, Install"

# Prebuilt packages: built once here, installed on a server with `sudo make install` and no compiler.
# PREFIX is compiled into ditchddos-xdp, so it has to be the one the server installs to.
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo unknown)
ARCH       ?= $(shell uname -m)
HOST_TAG   := $(shell . /etc/os-release 2>/dev/null && echo "$$ID$${VERSION_ID:+-$$VERSION_ID}")
TAG        ?= $(or $(HOST_TAG),linux)
PKGDIR     ?= packages
PKG        := ditchddos-$(VERSION)-$(TAG)-$(ARCH)
STAGE      := $(PKGDIR)/$(PKG)
# Separate build directories, so a package build never mixes with the everyday one.
L3_BUILD   ?= build/pkg-$(TAG)
L7_TARGET  ?= target/pkg-$(TAG)

# libbpf is linked statically, since servers often have none or an older one. The binaries still
# need the server's glibc to be at least as new as the build host's: build on the server's
# distribution, or use package-container.
package:
	$(MAKE) -C ditchddos-l3 BUILD=$(L3_BUILD) LIBBPF=bundled PREFIX=$(PREFIX) all
	$(MAKE) -C ditchddos-l7 TARGET_DIR=$(L7_TARGET) all
	rm -rf $(STAGE)
	mkdir -p $(STAGE)/ditchddos-l3/build $(STAGE)/ditchddos-l3/systemd $(STAGE)/ditchddos-l7/systemd \
		$(STAGE)/scripts
	cp Makefile $(STAGE)/Makefile
	cp scripts/ditchddos-emergency $(STAGE)/scripts/
	echo '$(VERSION)' >$(STAGE)/VERSION
	cp ditchddos-l3/Makefile $(STAGE)/ditchddos-l3/
	cp ditchddos-l3/systemd/ditchddos-xdp@.service $(STAGE)/ditchddos-l3/systemd/
	cp ditchddos-l3/$(L3_BUILD)/ditchddos-xdp ditchddos-l3/$(L3_BUILD)/ditchddos_kern.o \
		ditchddos-l3/$(L3_BUILD)/object-path $(STAGE)/ditchddos-l3/build/
	cp ditchddos-l7/Makefile $(STAGE)/ditchddos-l7/
	cp ditchddos-l7/systemd/ditchddos.service ditchddos-l7/systemd/sysusers.conf \
		$(STAGE)/ditchddos-l7/systemd/
	cp "ditchddos-l7/$$($(MAKE) --no-print-directory -s -C ditchddos-l7 TARGET_DIR=$(L7_TARGET) print-bin)" \
		$(STAGE)/ditchddos-l7/ditchddos
	cp README.md LICENSE $(STAGE)/
	tar -C $(PKGDIR) -czf $(STAGE).tar.gz $(PKG)
	@echo "$(STAGE).tar.gz: copy it to the server, then"
	@echo "  tar xzf $(PKG).tar.gz && cd $(PKG) && sudo make install"

# Builds the package inside a container of the server's distribution, so its glibc matches.
# DISTRO is any Debian or Ubuntu image, such as debian:12, debian:13 or ubuntu:24.04.
CONTAINER ?= $(shell command -v podman || command -v docker)
# The toolchain release.yml builds with, so that a package built here matches a release.
RUST_TOOLCHAIN ?= 1.100.0
DISTRO    ?= debian:12
DISTRO_TAG = $(subst :,-,$(DISTRO))

package-container:
	@[ -n "$(CONTAINER)" ] || { echo "needs podman or docker"; exit 1; }
	$(CONTAINER) run --rm -v "$(CURDIR)":/src -w /src \
		-v ditchddos-cargo:/root/.cargo -v ditchddos-rustup:/root/.rustup \
		-e DEBIAN_FRONTEND=noninteractive $(DISTRO) sh -euc '\
		apt-get update -qq; \
		apt-get install -y -qq --no-install-recommends make gcc libc6-dev libelf-dev \
			zlib1g-dev pkg-config curl ca-certificates >/dev/null; \
		sh scripts/install-clang.sh; \
		[ -x /root/.cargo/bin/rustup ] || curl -sSf https://sh.rustup.rs | \
			sh -s -- -y -q --profile minimal --default-toolchain none; \
		export PATH=/root/.cargo/bin:$$PATH; \
		rustup toolchain install -q --profile minimal $(RUST_TOOLCHAIN) && rustup default $(RUST_TOOLCHAIN); \
		trap "chown -R $(shell id -u):$(shell id -g) ditchddos-l3/build ditchddos-l7/target $(PKGDIR) 2>/dev/null || true" EXIT; \
		make package VERSION=$(VERSION) TAG=$(DISTRO_TAG) PREFIX=$(PREFIX) ARCH=$(ARCH) PKGDIR=$(PKGDIR)'
endif

.PHONY: all build-l3 build-l7 install install-l3 install-l7 install-emergency uninstall clean map dist package package-container
