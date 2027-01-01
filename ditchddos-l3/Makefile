# The object needs clang 18 or newer: what clang 14 to 17 make of xdp_filter -> filter_v6 ->
# synproxy_syn takes 544 bytes of stack, and the 6.1 verifier refuses a chain over 512. The newest
# clang-NN found wins over plain clang, which is 14 on Debian 12 and Ubuntu 22.04.
CLANG      ?= $(shell for c in clang-23 clang-22 clang-21 clang-20 clang-19 clang-18 clang; do \
		command -v $$c >/dev/null 2>&1 && { echo $$c; break; }; done)
CLANG_MIN  := 18
# ALLOW_OLD_CLANG=1 builds with an older clang anyway, for kernels whose verifier allows more.
ALLOW_OLD_CLANG ?=
CC         ?= cc
CFLAGS     ?= -O2 -g -Wall -Wextra -Werror
PREFIX     ?= /usr/local
BINDIR     ?= $(PREFIX)/bin
LIBDIR     ?= $(PREFIX)/lib/ditchddos
UNITDIR    ?= /etc/systemd/system
# L7's base directory: the unit checks the emergency marker and L7's state there.
CONFDIR    ?= /etc/ditchddos
HEADER    := include/ditchddos_maps.h
BUILD      ?= build
# NOBUILD=1 installs what is already in $(BUILD) and never compiles, for binaries built elsewhere.
NOBUILD    ?=

# tcx and bpf_ksym_exists need libbpf 1.3. Debian 12 and Ubuntu 22.04 ship older ones, so there a
# pinned release is built and linked statically, which needs libelf-dev, zlib1g-dev and network
# access once. LIBBPF=system or LIBBPF=bundled overrides the choice.
LIBBPF_VERSION := 1.5.0
LIBBPF_SHA256  := 53492aff6dd47e4da04ef5e672d753b9743848bdb38e9d90eafbe190b7983c44
LIBBPF_URL     := https://github.com/libbpf/libbpf/archive/refs/tags/v$(LIBBPF_VERSION).tar.gz
LIBBPF_DIR     := $(BUILD)/libbpf
LIBBPF ?= $(shell pkg-config --atleast-version=1.3 libbpf 2>/dev/null && echo system || echo bundled)

ifeq ($(LIBBPF),bundled)
LIBBPF_DEP    := $(LIBBPF_DIR)/libbpf.a
# libbpf's copy of the kernel UAPI headers comes first, since older distributions ship headers
# without the tcx attach types (Linux 6.6) that the loader names.
LIBBPF_CFLAGS := -I$(LIBBPF_DIR)/include -I$(LIBBPF_DIR)/source/include/uapi
LIBBPF_LIBS   := $(LIBBPF_DIR)/libbpf.a -lelf -lz
else
LIBBPF_DEP    :=
LIBBPF_CFLAGS :=
LIBBPF_LIBS   := -lbpf
endif

# linux/icmp.h pulls in glibc's sys/socket.h, and for the bpf target, which is not __x86_64__,
# gnu/stubs.h then wants gnu/stubs-32.h, which only multilib installs ship. It only lists functions
# glibc lacks, so an empty one stands in, searched after the system's own.
BPF_STUBS  := $(BUILD)/bpf-include/gnu/stubs-32.h
# The prefix maps keep the build and checkout directories out of the debug info, so that the same
# source and clang give the same object anywhere: the release checks it ships the object CI loaded.
BPF_CFLAGS := -O2 -g -target bpf -mcpu=v3 -Wall -Wextra -Werror -Iinclude $(LIBBPF_CFLAGS) \
              -gno-record-command-line -ffile-prefix-map=$(CURDIR)=. -ffile-prefix-map=$(BUILD)/=build/ \
              -idirafter $(BUILD)/bpf-include \
              -I/usr/include/$(shell uname -m)-linux-gnu

all: $(BUILD)/ditchddos_kern.o $(BUILD)/ditchddos-xdp

$(BUILD):
	mkdir -p $(BUILD)

$(LIBBPF_DIR)/libbpf.a: | $(BUILD)
	rm -rf $(LIBBPF_DIR) && mkdir -p $(LIBBPF_DIR)/source
	curl -sSfL -o $(LIBBPF_DIR)/libbpf.tar.gz $(LIBBPF_URL)
	echo '$(LIBBPF_SHA256)  $(LIBBPF_DIR)/libbpf.tar.gz' | sha256sum -c --quiet -
	tar -xzf $(LIBBPF_DIR)/libbpf.tar.gz -C $(LIBBPF_DIR)/source --strip-components=1
	$(MAKE) -C $(LIBBPF_DIR)/source/src BUILD_STATIC_ONLY=y OBJDIR=$(CURDIR)/$(LIBBPF_DIR) \
		DESTDIR=$(CURDIR)/$(LIBBPF_DIR) PREFIX= INCLUDEDIR=/include CFLAGS='-O2 -fPIC' \
		install_headers $(CURDIR)/$(LIBBPF_DIR)/libbpf.a

$(BPF_STUBS): | $(BUILD)
	mkdir -p $(dir $@) && : >$@

$(BUILD)/ditchddos_kern.o: src/ditchddos_kern.bpf.c src/stage_maps.bpf.h src/stages.bpf.h $(HEADER) include/ditchddos_siphash.h $(LIBBPF_DEP) \
		| $(BUILD) $(BPF_STUBS)
	@major=$$($(CLANG) -dumpversion 2>/dev/null | cut -d. -f1); \
	if [ -z "$(ALLOW_OLD_CLANG)" ] && ! [ "$${major:-0}" -ge $(CLANG_MIN) ] 2>/dev/null; then \
		echo "$(or $(CLANG),clang) is version $${major:-missing}; the BPF object needs clang $(CLANG_MIN) or newer,"; \
		echo "or the 6.1 kernel's verifier refuses it. Install clang-$(CLANG_MIN) (Ubuntu 24.04 and Debian 13 ship it;"; \
		echo "on Debian 12 and Ubuntu 22.04 use apt.llvm.org) and pass CLANG=clang-$(CLANG_MIN) if it is not found."; \
		exit 1; \
	fi
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# Relinks the CLI when the libbpf choice changes, so a package never keeps a system-linked binary.
$(BUILD)/libbpf-choice: FORCE | $(BUILD)
	@echo '$(LIBBPF)' | cmp -s - $@ || echo '$(LIBBPF)' >$@

# The object path is compiled in, so a different PREFIX needs a rebuild.
$(BUILD)/object-path: FORCE | $(BUILD)
	@echo '$(LIBDIR)/ditchddos_kern.o' | cmp -s - $@ || echo '$(LIBDIR)/ditchddos_kern.o' >$@

$(BUILD)/ditchddos-xdp: src/ditchddos_xdp.c src/ditchddos_xdp_stages.h $(HEADER) $(BUILD)/object-path $(BUILD)/libbpf-choice \
		$(LIBBPF_DEP) | $(BUILD)
	$(CC) $(CFLAGS) -Iinclude $(LIBBPF_CFLAGS) -DDEFAULT_OBJECT='"$(LIBDIR)/ditchddos_kern.o"' $< \
		-o $@ $(LIBBPF_LIBS)

$(BUILD)/datapath_test: tests/datapath_test.c tests/stages_test.h $(HEADER) include/ditchddos_siphash.h $(LIBBPF_DEP) | $(BUILD)
	$(CC) $(CFLAGS) -Iinclude $(LIBBPF_CFLAGS) $< -o $@ $(LIBBPF_LIBS)

$(BUILD)/synproxy_peer: tests/synproxy_peer.c | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@

$(BUILD)/xdp_pass.o: tests/xdp_pass.bpf.c $(LIBBPF_DEP) | $(BUILD) $(BPF_STUBS)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BUILD)/ditchddos-xdp@.service: systemd/ditchddos-xdp@.service FORCE | $(BUILD)
	sed -e 's|@BINDIR@|$(BINDIR)|g' -e 's|@CONFDIR@|$(CONFDIR)|g' $< >$@

test: $(BUILD)/ditchddos_kern.o $(BUILD)/datapath_test
	$(BUILD)/datapath_test $(BUILD)/ditchddos_kern.o

# A binary built on a newer distribution needs a newer glibc, and one linked against the system
# libbpf needs that library; ldd names either before anything is copied.
check-prebuilt:
	@for f in $(BUILD)/ditchddos-xdp $(BUILD)/ditchddos_kern.o $(BUILD)/object-path; do \
		[ -e $$f ] || { echo "$$f is missing: build it first, or run make without NOBUILD"; exit 1; }; \
	done
	@if [ "$$(cat $(BUILD)/object-path)" != '$(LIBDIR)/ditchddos_kern.o' ]; then \
		echo "ditchddos-xdp was built to load $$(cat $(BUILD)/object-path), not"; \
		echo "$(LIBDIR)/ditchddos_kern.o: install with the PREFIX it was built with"; exit 1; \
	fi
	@if [ -z "$(DESTDIR)" ] && command -v ldd >/dev/null; then \
		problems=$$(LC_ALL=C ldd $(BUILD)/ditchddos-xdp 2>&1) || true; \
		case "$$problems" in *"not found"*|*"not a dynamic"*) \
			echo "$(BUILD)/ditchddos-xdp cannot run on this host:"; echo "$$problems"; \
			echo "Build it on this distribution, or with 'make package-container' at the repository root."; \
			echo "A missing libelf or libz: apt install libelf1 zlib1g (libelf1t64 on Debian 13, Ubuntu 24.04)"; \
			exit 1;; \
		esac; \
	fi

# The object stays outside /etc/ditchddos, which the L7 service account can write, because root
# loads it into the kernel.
install: $(if $(NOBUILD),check-prebuilt,all) $(BUILD)/ditchddos-xdp@.service
	install -D -m 755 $(BUILD)/ditchddos-xdp $(DESTDIR)$(BINDIR)/ditchddos-xdp
	install -D -m 644 $(BUILD)/ditchddos_kern.o $(DESTDIR)$(LIBDIR)/ditchddos_kern.o
	install -D -m 644 $(BUILD)/ditchddos-xdp@.service $(DESTDIR)$(UNITDIR)/ditchddos-xdp@.service
	rm -f $(DESTDIR)/etc/ditchddos/xdp/ditchddos_kern.o
	-rmdir $(DESTDIR)/etc/ditchddos/xdp 2>/dev/null
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null; then systemctl daemon-reload; fi
	@# Instances enabled while the unit said RequiredBy= are linked from ditchddos.service.requires,
	@# which would still stop L7 with the filter; enabling them again links them the new way.
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null; then \
		for link in $(UNITDIR)/ditchddos.service.requires/ditchddos-xdp@*.service; do \
			[ -L "$$link" ] || continue; \
			unit=$$(basename "$$link"); \
			if systemctl reenable "$$unit" >/dev/null 2>&1; then \
				echo "Relinked $$unit: L7 now only wants it"; \
			else \
				echo "Could not relink $$unit: run systemctl reenable $$unit"; \
			fi; \
		done; \
	fi
	@if [ -e $(DESTDIR)$(UNITDIR)/ditchddos-xdp.service ]; then \
		echo "The old ditchddos-xdp.service is still installed: run"; \
		echo "  systemctl disable --now ditchddos-xdp && rm $(UNITDIR)/ditchddos-xdp.service"; \
	fi
	@echo "Start filtering with: systemctl enable --now ditchddos-xdp@<interface>"

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/ditchddos-xdp $(DESTDIR)$(LIBDIR)/ditchddos_kern.o \
		$(DESTDIR)$(UNITDIR)/ditchddos-xdp@.service
	-rmdir $(DESTDIR)$(LIBDIR)

clean:
	rm -rf $(BUILD)

.PHONY: all test check-prebuilt install uninstall clean FORCE
