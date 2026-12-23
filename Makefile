# The test gate. CI runs exactly this target.
.PHONY: gate fmt-check vet test build notices notices-check security ebpf

GOVULNCHECK := v1.10.0

gate: fmt-check vet test build notices-check

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

build:
	go build -mod=readonly -o bin/zoyya ./cmd/zoyya

# Known vulnerabilities that zoyya's code reaches, in the standard library of
# the Go that runs it and in the modules go.mod requires. It reads the Go
# vulnerability database over the network, so CI runs it as its own job,
# beside the gate.
security:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK) ./...

# THIRD_PARTY_NOTICES and the licence check, over the modules linked into zoyya and zoyyad
# on Linux, macOS and Windows. The tool reads the module cache only and downloads nothing:
# notices-check first fills the cache with the modules go.mod requires and checks them
# against go.sum.
notices:
	go run ./tools/notices

notices-check:
	go mod download
	go mod verify
	go run ./tools/notices -check

# The eBPF objects, from the GPL-2.0-only sources in bpf/. They are committed,
# so the gate needs no clang; CI builds them again with the same clang and
# fails on any byte of difference. Paths in the debug data are relative, so
# the object does not depend on where the checkout is.
CLANG ?= clang-18
CLANG_VERSION := 18.1.3
EBPF_OBJECTS := internal/sensor/linux/objects

ebpf:
	@$(CLANG) --version | grep -q 'clang version $(CLANG_VERSION)\b' || \
		{ echo "make ebpf needs clang $(CLANG_VERSION) (CLANG=$(CLANG))"; exit 1; }
	$(CLANG) -target bpfel -mcpu=v3 -O2 -g -Wall -Werror \
		-fdebug-compilation-dir=. -fdebug-prefix-map=$(CURDIR)=. \
		-c bpf/sensor.c -o $(EBPF_OBJECTS)/sensor.bpf.o
