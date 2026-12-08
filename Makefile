.PHONY: help build ebpf test clean fmt lint run docker vmlinux deb deb-clean

VERSION ?= 0.1.0
BUILD_TIME := $(shell date -u '+%Y-%m-%d %H:%M:%S')
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo 'unknown')

help:
	@echo "elf-owl build targets:"
	@echo "  make build       - Build elf-owl binary"
	@echo "  make ebpf        - Build eBPF object files (pkg/ebpf/programs/bin/*.o)"
	@echo "  make test        - Run all tests"
	@echo "  make unit-test   - Run unit tests only"
	@echo "  make integration-test - Run root-only eBPF kernel tests (skip unless root + ELFOWL_EBPF_INTEGRATION=1)"
	@echo "  make clean       - Remove build artifacts"
	@echo "  make fmt         - Format code"
	@echo "  make lint        - Run linter"
	@echo "  make run         - Run agent locally"
	@echo "  make docker      - Build Docker image"
	@echo "  make deb         - Build a native Devuan/OpenRC .deb package"
	@echo "  make deb-clean   - Remove generated .deb packages"

build:
	@echo "Building elf-owl v$(VERSION)..."
	go build \
		-ldflags="-X main.version=$(VERSION) -X 'main.buildTime=$(BUILD_TIME)' -X main.gitCommit=$(GIT_COMMIT)" \
		-o elf-owl \
		cmd/elf-owl/main.go
	@echo "✓ Binary created: ./elf-owl"

ebpf:
	@echo "Building eBPF objects..."
	$(MAKE) -C pkg/ebpf/programs all
	@echo "✓ eBPF objects ready in pkg/ebpf/programs/bin"

test: unit-test integration-test
	@echo "✓ All tests passed"

unit-test:
	@echo "Running unit tests..."
	go test -v -race -coverprofile=coverage.out ./pkg/...
	@echo "✓ Unit tests passed"

# ANCHOR: Integration test target - Fix: pointed at missing ./test/integration - Nov 29, 2026
# Kernel eBPF tests live behind the `integration` build tag in pkg/ebpf. They skip
# cleanly unless run as root with ELFOWL_EBPF_INTEGRATION=1 and built eBPF objects.
integration-test:
	@echo "Running integration tests..."
	go test -v -race -tags integration ./pkg/ebpf/...
	@echo "✓ Integration tests passed"

clean:
	@echo "Cleaning build artifacts..."
	rm -f elf-owl coverage.out
	go clean
	@echo "✓ Clean complete"

fmt:
	@echo "Formatting code..."
	gofmt -w .
	@echo "✓ Formatting complete"

lint:
	@echo "Running linter..."
	golangci-lint run ./...
	@echo "✓ Linter passed"

run: build
	@echo "Running elf-owl..."
	./elf-owl

# ANCHOR: vmlinux.h for image builds - Fix: image build depended on host sysfs - Dec 8, 2026
# Dumps this machine's kernel BTF into vmlinux.h using bpftool in a throwaway container,
# so only Docker is needed. The Dockerfile requires the header in the build context.
VMLINUX_H := pkg/ebpf/programs/vmlinux.h
BTF_TOOL_IMAGE ?= debian:bookworm-slim

vmlinux: $(VMLINUX_H)

$(VMLINUX_H):
	@test -r /sys/kernel/btf/vmlinux || { echo "/sys/kernel/btf/vmlinux not found: this kernel has no BTF"; exit 1; }
	@echo "Generating $@ from /sys/kernel/btf/vmlinux..."
	docker run --rm -v /sys/kernel/btf/vmlinux:/btf/vmlinux:ro $(BTF_TOOL_IMAGE) \
		sh -c 'apt-get update -qq >/dev/null && apt-get install -y -qq bpftool >/dev/null && bpftool btf dump file /btf/vmlinux format c' \
		> $@.tmp
	mv $@.tmp $@

# ANCHOR: Docker build args - Feature: version info in container image - Nov 29, 2026
# Passes the same version metadata as `make build`; .git is not in the build context.
docker: $(VMLINUX_H)
	@echo "Building Docker image..."
	docker build -t elf-owl:$(VERSION) -f Dockerfile \
		--build-arg VERSION=$(VERSION) \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg "BUILD_TIME=$(BUILD_TIME)" .
	@echo "✓ Docker image created: elf-owl:$(VERSION)"

# ANCHOR: Devuan binary package target - Feature: native OpenRC .deb packaging
deb:
	VERSION=$(VERSION) ./packaging/devuan/build-deb.sh

deb-clean:
	rm -f dist/elf-owl_*.deb

mod-tidy:
	@echo "Tidying Go modules..."
	go mod tidy
	go mod download
	@echo "✓ Modules tidied"

version:
	@echo "elf-owl version $(VERSION)"
	@echo "Build time: $(BUILD_TIME)"
	@echo "Git commit: $(GIT_COMMIT)"
