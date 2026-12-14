# The test gate. CI runs exactly this target.
.PHONY: gate fmt-check vet test build

gate: fmt-check vet test build

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

build:
	go build -mod=readonly -o bin/zoyya ./cmd/zoyya
