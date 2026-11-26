.PHONY: unit integration fuzz bench build lint size-check clean

BINARY := dist/pgseal
LDFLAGS := -s -w

unit:
	go test -race -shuffle=on -count=1 ./...

integration:
	go test -tags=integration -race -v -count=1 ./test/integration/...

fuzz:
	go test -fuzz=FuzzDiffRandomSnaps -fuzztime=10s ./internal/diff/...
	go test -fuzz=FuzzNormalizeExpr -fuzztime=10s ./internal/rls/...

bench:
	go test -bench=BenchmarkDiff500T5000C -benchmem ./internal/diff/...

build:
	@mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/pgseal

size-check: build
	@SIZE=$$(wc -c < $(BINARY)); \
	echo "Binary size: $$SIZE bytes"; \
	if [ "$$SIZE" -ge 15728640 ]; then \
		echo "ERROR: binary exceeds 15MB limit"; exit 1; \
	fi

lint:
	go vet ./...
	@if command -v govulncheck >/dev/null 2>&1; then govulncheck ./...; fi

clean:
	rm -rf dist
