# syntax=docker/dockerfile:1
# ANCHOR: Container image build - Feature: make docker / Helm image - Nov 29, 2026
# Stage 1 compiles the eBPF objects and a static Go binary (objects embedded via go:embed).
# Stage 2 is a minimal distroless runtime. The agent runs as root (see the DaemonSet
# securityContext) and reads its config from /etc/elf-owl/elf-owl.yaml, which Helm and
# kustomize mount. No ./config directory is shipped, so the mounted file always wins.

ARG GO_VERSION=1.25

FROM golang:${GO_VERSION}-bookworm AS build

RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libbpf-dev bpftool make \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ cmd/
COPY pkg/ pkg/

# ANCHOR: vmlinux.h as an explicit build input - Fix: image build depended on host sysfs - Dec 8, 2026
# CO-RE needs vmlinux.h, which comes from a kernel's BTF. A build container can't rely on
# reading /sys/kernel/btf/vmlinux (BuildKit does not guarantee it), so the header must be
# in the build context: `make docker` generates it first. TARGETARCH is set by buildx
# (amd64 / arm64) and mapped to the BPF target arch.
ARG TARGETARCH=amd64
RUN test -s pkg/ebpf/programs/vmlinux.h || { \
      echo "pkg/ebpf/programs/vmlinux.h is missing from the build context." >&2; \
      echo "Run 'make docker' (generates it from this machine's kernel BTF) or 'make vmlinux' before 'docker build'." >&2; \
      exit 1; } \
 && case "${TARGETARCH}" in \
      amd64) BPF_ARCH=x86 ;; \
      arm64) BPF_ARCH=arm64 ;; \
      *) echo "unsupported TARGETARCH ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && make -C pkg/ebpf/programs all TARGET_ARCH="${BPF_ARCH}"

ARG VERSION=0.1.0
ARG GIT_COMMIT=unknown
ARG BUILD_TIME=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X 'main.buildTime=${BUILD_TIME}' -X main.gitCommit=${GIT_COMMIT}" \
      -o /out/elf-owl ./cmd/elf-owl

FROM gcr.io/distroless/static-debian12

COPY --from=build /out/elf-owl /usr/local/bin/elf-owl

# ANCHOR: License texts in the image - Fix: image distributed binaries without license terms - Dec 8, 2026
# The binary is GPL-3.0 and embeds eBPF objects licensed GPL-2.0-only OR BSD-2-Clause,
# so ship both sets of terms alongside it.
COPY LICENSE /usr/share/licenses/elf-owl/LICENSE
COPY LICENSES/ /usr/share/licenses/elf-owl/LICENSES/

WORKDIR /
EXPOSE 9090 9091
ENTRYPOINT ["/usr/local/bin/elf-owl"]
