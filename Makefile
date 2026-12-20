# The test gate. CI runs exactly this target.
.PHONY: gate fmt-check vet test build notices notices-check

gate: fmt-check vet test build notices-check

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

build:
	go build -mod=readonly -o bin/zoyya ./cmd/zoyya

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
