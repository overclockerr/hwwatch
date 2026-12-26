PREFIX  ?= /usr/local
CLANG   ?= clang
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
ARCH    := $(shell uname -m)
# Used by "make web": address of the web UI and extra hwwatch flags.
WEB_ADDR ?= 127.0.0.1:9090
ARGS     ?=

# Debian/Ubuntu keep <asm/types.h> in a multiarch directory that clang does
# not search when targeting BPF.
# -ffile-prefix-map keeps the builder's absolute paths out of the committed
# object's debug info.
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 \
	-ffile-prefix-map=$(CURDIR)=. \
	$(if $(wildcard /usr/include/$(ARCH)-linux-gnu),-I/usr/include/$(ARCH)-linux-gnu)
GO_LDFLAGS := -s -w -X main.version=$(VERSION)

all: hwwatch

bpf/hwwatch.bpf.o: bpf/hwwatch.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	sha256sum bpf/hwwatch.bpf.c bpf/hwwatch.bpf.o > bpf/SHA256SUMS

hwwatch: bpf/hwwatch.bpf.o $(wildcard *.go) go.mod $(wildcard web/templates/* web/static/*)
	go build -trimpath -ldflags "$(GO_LDFLAGS)" -o $@ .

# Rebuilds the web UI stylesheet (committed, like the BPF object). Run after
# changing classes in web/templates or web/static/app.js. Needs Node/npm.
css:
	cd web && npm ci --no-fund --no-audit && npm run -s build

test: bpf/hwwatch.bpf.o
	go vet ./...
	go test ./...

# Needs root: runs the monitor with the web UI in the foreground, without
# systemd and without installing anything. Ctrl+C stops it.
# Example: make web WEB_ADDR=127.0.0.1:8080 ARGS="-notify off"
web: hwwatch
	@echo "Web UI: http://$(WEB_ADDR)/ (Ctrl+C to stop)"
	sudo ./hwwatch -web $(WEB_ADDR) $(ARGS)

# No root needed: checks that every target exists in the running kernel.
check: hwwatch
	./hwwatch -check

# Needs root: loads and attaches every hook, then exits.
probe: hwwatch
	sudo ./hwwatch -probe

# Needs root: injects simulated faults and checks that they are detected.
selftest: hwwatch
	sudo ./test/selftest.sh

# Static binary + docs, as published on GitHub releases.
dist: bpf/hwwatch.bpf.o
	rm -rf dist && mkdir -p dist/hwwatch-$(VERSION)-linux-amd64
	CGO_ENABLED=0 go build -trimpath -ldflags "$(GO_LDFLAGS)" -o dist/hwwatch-$(VERSION)-linux-amd64/hwwatch .
	cp -r README.md README.pt-BR.md LICENSE LICENSES packaging dist/hwwatch-$(VERSION)-linux-amd64/
	tar -C dist -czf dist/hwwatch-$(VERSION)-linux-amd64.tar.gz hwwatch-$(VERSION)-linux-amd64
	cd dist && sha256sum hwwatch-$(VERSION)-linux-amd64.tar.gz > SHA256SUMS

install: hwwatch
	install -Dm755 hwwatch $(DESTDIR)$(PREFIX)/bin/hwwatch
	install -Dm644 packaging/hwwatch.service $(DESTDIR)/etc/systemd/system/hwwatch.service
	@echo "Enable with: sudo systemctl daemon-reload && sudo systemctl enable --now hwwatch"
	@echo "Web UI: http://localhost:9090/"

uninstall:
	-systemctl disable --now hwwatch
	rm -f $(DESTDIR)$(PREFIX)/bin/hwwatch $(DESTDIR)/etc/systemd/system/hwwatch.service

clean:
	rm -rf hwwatch dist

.PHONY: all css test web check probe selftest dist install uninstall clean
