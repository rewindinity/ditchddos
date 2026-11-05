CLANG      ?= clang
CC         ?= cc
CFLAGS     ?= -O2 -g -Wall -Wextra -Werror
PREFIX     ?= /usr/local
BINDIR     ?= $(PREFIX)/bin
LIBDIR     ?= $(PREFIX)/lib/ditchddos
UNITDIR    ?= /etc/systemd/system
BPF_CFLAGS := -O2 -g -target bpf -mcpu=v3 -Wall -Wextra -Werror -Iinclude \
              -I/usr/include/$(shell uname -m)-linux-gnu
HEADER     := include/ditchddos_maps.h
BUILD      := build

all: $(BUILD)/ditchddos_kern.o $(BUILD)/ditchddos-xdp

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/ditchddos_kern.o: src/ditchddos_kern.bpf.c $(HEADER) include/ditchddos_siphash.h | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# The object path is compiled in, so a different PREFIX needs a rebuild.
$(BUILD)/object-path: FORCE | $(BUILD)
	@echo '$(LIBDIR)/ditchddos_kern.o' | cmp -s - $@ || echo '$(LIBDIR)/ditchddos_kern.o' >$@

$(BUILD)/ditchddos-xdp: src/ditchddos_xdp.c $(HEADER) $(BUILD)/object-path | $(BUILD)
	$(CC) $(CFLAGS) -Iinclude -DDEFAULT_OBJECT='"$(LIBDIR)/ditchddos_kern.o"' $< -o $@ -lbpf

$(BUILD)/datapath_test: tests/datapath_test.c $(HEADER) include/ditchddos_siphash.h | $(BUILD)
	$(CC) $(CFLAGS) -Iinclude $< -o $@ -lbpf

$(BUILD)/synproxy_peer: tests/synproxy_peer.c | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@

$(BUILD)/xdp_pass.o: tests/xdp_pass.bpf.c | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BUILD)/ditchddos-xdp@.service: systemd/ditchddos-xdp@.service FORCE | $(BUILD)
	sed 's|@BINDIR@|$(BINDIR)|g' $< >$@

test: $(BUILD)/ditchddos_kern.o $(BUILD)/datapath_test
	$(BUILD)/datapath_test $(BUILD)/ditchddos_kern.o

# The object stays outside /etc/ditchddos, which the L7 service account can write, because root
# loads it into the kernel.
install: all $(BUILD)/ditchddos-xdp@.service
	install -D -m 755 $(BUILD)/ditchddos-xdp $(DESTDIR)$(BINDIR)/ditchddos-xdp
	install -D -m 644 $(BUILD)/ditchddos_kern.o $(DESTDIR)$(LIBDIR)/ditchddos_kern.o
	install -D -m 644 $(BUILD)/ditchddos-xdp@.service $(DESTDIR)$(UNITDIR)/ditchddos-xdp@.service
	rm -f $(DESTDIR)/etc/ditchddos/xdp/ditchddos_kern.o
	-rmdir $(DESTDIR)/etc/ditchddos/xdp 2>/dev/null
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null; then systemctl daemon-reload; fi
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

.PHONY: all test install uninstall clean FORCE
