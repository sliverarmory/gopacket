# Makefile for gopacket

TOOLS=$(shell ls tools/)
GO_BUILD_CACHE ?= $(if $(GOCACHE),$(GOCACHE),$(if $(TMPDIR),$(TMPDIR),/tmp)/gopacket-go-build-cache)
GO_MODULE_CACHE ?= $(if $(GOMODCACHE),$(GOMODCACHE),$(if $(TMPDIR),$(TMPDIR),/tmp)/gopacket-go-mod-cache)

all: build

build:
	@mkdir -p bin/ "$(GO_BUILD_CACHE)" "$(GO_MODULE_CACHE)"
	@for tool in $(TOOLS); do \
		echo "[*] Building $$tool..."; \
		GOCACHE="$(GO_BUILD_CACHE)" GOMODCACHE="$(GO_MODULE_CACHE)" CGO_ENABLED=0 go build -o bin/$$tool tools/$$tool/main.go; \
	done

clean:
	rm -rf bin/

.PHONY: all build clean
