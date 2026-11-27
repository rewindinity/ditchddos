CARGO       ?= cargo
PREFIX      ?= /usr/local
BINDIR      ?= $(PREFIX)/bin
CONFDIR     ?= /etc/ditchddos
UNITDIR     ?= /etc/systemd/system
SYSUSERSDIR ?= /etc/sysusers.d
SERVICE     := ditchddos
# `lowmem` builds where fat LTO would run out of memory, below 4 GiB of RAM.
PROFILE     ?= $(shell awk '/^MemTotal:/ { print ($$2 < 4000000 ? "lowmem" : "release") }' \
                 /proc/meminfo 2>/dev/null || echo release)
TARGET_DIR  ?= target
BIN         ?= $(TARGET_DIR)/$(PROFILE)/ditchddos
BUILD       ?= $(TARGET_DIR)/install
# NOBUILD=1 installs $(BIN) as it is and never runs cargo, for a binary built elsewhere.
NOBUILD     ?=
CARGO_BUILD := $(CARGO) build --profile $(PROFILE) --target-dir $(TARGET_DIR) --locked --bin ditchddos
SUBST       := sed -e 's|@BINDIR@|$(BINDIR)|g' -e 's|@CONFDIR@|$(CONFDIR)|g'

all:
	$(CARGO_BUILD)

# Built only when missing, so that `make && sudo make install` does not compile as root.
$(BIN):
	$(CARGO_BUILD)

print-bin:
	@echo '$(BIN)'

# A binary built on a newer distribution needs a newer glibc than this host has, which ldd names
# before anything is copied.
check-prebuilt:
	@[ -e '$(BIN)' ] || { echo "$(BIN) is missing: build it first, or pass BIN=<path>"; exit 1; }
	@if [ -z "$(DESTDIR)" ] && command -v ldd >/dev/null; then \
		problems=$$(LC_ALL=C ldd '$(BIN)' 2>&1) || true; \
		case "$$problems" in *"not found"*|*"not a dynamic"*) \
			echo "$(BIN) cannot run on this host:"; echo "$$problems"; \
			echo "Build it on this distribution, or with 'make package-container' at the repository root."; \
			exit 1;; \
		esac; \
	fi

$(BUILD)/%: systemd/% FORCE | $(BUILD)
	$(SUBST) $< >$@

$(BUILD):
	mkdir -p $(BUILD)

install: $(if $(NOBUILD),check-prebuilt,$(BIN)) $(BUILD)/ditchddos.service $(BUILD)/sysusers.conf
	install -D -m 755 $(BIN) $(DESTDIR)$(BINDIR)/ditchddos
	install -D -m 644 $(BUILD)/ditchddos.service $(DESTDIR)$(UNITDIR)/ditchddos.service
	install -D -m 644 $(BUILD)/sysusers.conf $(DESTDIR)$(SYSUSERSDIR)/ditchddos.conf
	install -d -m 750 $(DESTDIR)$(CONFDIR)
	@if [ -z "$(DESTDIR)" ]; then \
		if command -v systemd-sysusers >/dev/null; then \
			systemd-sysusers $(SYSUSERSDIR)/ditchddos.conf; \
		elif ! getent passwd $(SERVICE) >/dev/null; then \
			useradd --system --user-group --home-dir $(CONFDIR) --no-create-home \
				--shell /usr/sbin/nologin $(SERVICE); \
		fi; \
		chown -R $(SERVICE):$(SERVICE) $(CONFDIR); \
		if command -v systemctl >/dev/null; then systemctl daemon-reload; fi; \
		echo "Installed. Next:"; \
		echo "  systemctl enable --now ditchddos-xdp@<interface>   (skip without XDP)"; \
		echo "  systemctl enable --now ditchddos"; \
		echo "  journalctl -u ditchddos   (shows the setup URL on a first start)"; \
	fi

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/ditchddos $(DESTDIR)$(UNITDIR)/ditchddos.service \
		$(DESTDIR)$(SYSUSERSDIR)/ditchddos.conf
	@echo "$(CONFDIR) and the $(SERVICE) account were kept."

clean:
	$(CARGO) clean

# Needs `cargo install cargo-audit cargo-deny`; both fetch the RustSec advisory database.
audit:
	$(CARGO) audit --deny warnings
	$(CARGO) deny check advisories bans sources

.PHONY: all print-bin check-prebuilt install uninstall clean audit FORCE
