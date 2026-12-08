# Better Call SOAR — build and test entry points.
#
# The package lives under internal/app and the only main is cmd/minisoar, so
# every target names the package explicitly instead of building "."
BINARY ?= minisoar-go
GO     ?= go

# mattn/go-sqlite3 is a cgo package: the build needs a C toolchain and must not
# be silently disabled by the caller's environment.
export CGO_ENABLED = 1

.PHONY: all build test vet fmt fmt-check run clean

all: fmt-check vet test build

build:
	$(GO) build -trimpath -o $(BINARY) ./cmd/minisoar

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w cmd internal

fmt-check:
	@out="$$(gofmt -l cmd internal)"; \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

run:
	$(GO) run ./cmd/minisoar

clean:
	rm -f $(BINARY)
