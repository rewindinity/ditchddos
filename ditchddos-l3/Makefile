CLANG      ?= clang
CC         ?= cc
CFLAGS     ?= -O2 -g -Wall -Wextra -Werror
BPF_CFLAGS := -O2 -g -target bpf -mcpu=v3 -Wall -Wextra -Werror -Iinclude \
              -I/usr/include/$(shell uname -m)-linux-gnu
HEADER     := include/ditchddos_maps.h
BUILD      := build

all: $(BUILD)/ditchddos_kern.o $(BUILD)/ditchddos-xdp

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/ditchddos_kern.o: src/ditchddos_kern.bpf.c $(HEADER) | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BUILD)/ditchddos-xdp: src/ditchddos_xdp.c $(HEADER) | $(BUILD)
	$(CC) $(CFLAGS) -Iinclude $< -o $@ -lbpf

$(BUILD)/datapath_test: tests/datapath_test.c $(HEADER) | $(BUILD)
	$(CC) $(CFLAGS) -Iinclude $< -o $@ -lbpf

test: $(BUILD)/ditchddos_kern.o $(BUILD)/datapath_test
	$(BUILD)/datapath_test $(BUILD)/ditchddos_kern.o

install: all
	install -D -m 755 $(BUILD)/ditchddos-xdp $(DESTDIR)/usr/local/bin/ditchddos-xdp
	install -D -m 644 $(BUILD)/ditchddos_kern.o $(DESTDIR)/etc/ditchddos/xdp/ditchddos_kern.o
	install -D -m 644 systemd/ditchddos-xdp.service \
		$(DESTDIR)/etc/systemd/system/ditchddos-xdp.service

clean:
	rm -rf $(BUILD)

.PHONY: all test install clean
