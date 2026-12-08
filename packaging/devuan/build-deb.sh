#!/bin/sh
set -eu

# ANCHOR: Native Devuan package builder - Feature: OpenRC .deb packaging
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

version=${VERSION:-${1:-0.1.0}}
case "$version" in
	*[!A-Za-z0-9.+:~-]*|'') echo "Invalid Debian package version: $version" >&2; exit 2 ;;
esac

for tool in go clang bpftool dpkg-deb dpkg install sed make; do
	command -v "$tool" >/dev/null 2>&1 || {
		echo "Missing build tool: $tool" >&2
		exit 1
	}
done

deb_arch=$(dpkg --print-architecture)
machine=$(uname -m)
case "$deb_arch:$machine" in
	amd64:x86_64) bpf_arch=x86; go_arch=amd64 ;;
	arm64:aarch64) bpf_arch=arm64; go_arch=arm64 ;;
	*)
		echo "Only native amd64 and arm64 builds are supported (dpkg=$deb_arch, kernel=$machine)." >&2
		exit 1
		;;
esac

if [ ! -r /sys/kernel/btf/vmlinux ]; then
	echo "Host kernel BTF is required at /sys/kernel/btf/vmlinux." >&2
	exit 1
fi

echo "Building native eBPF objects for $deb_arch..."
# Keep the tracked .gitkeep used by go:embed; rebuild ignored native artifacts.
rm -f pkg/ebpf/programs/bin/*.o pkg/ebpf/programs/vmlinux.h
make -C pkg/ebpf/programs all TARGET_ARCH="$bpf_arch"

echo "Building elf-owl binary..."
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH="$go_arch" go build -trimpath \
	-ldflags="-s -w -X main.version=$version" \
	-o dist/elf-owl ./cmd/elf-owl

package_root=$(mktemp -d)
trap 'rm -rf "$package_root"' EXIT HUP INT TERM

install -d -m 0755 \
	"$package_root/DEBIAN" \
	"$package_root/usr/bin" \
	"$package_root/usr/share/elf-owl" \
	"$package_root/usr/share/doc/elf-owl" \
	"$package_root/etc/elf-owl" \
	"$package_root/etc/conf.d" \
	"$package_root/etc/init.d" \
	"$package_root/var/lib/elf-owl/queue"

install -m 0755 dist/elf-owl "$package_root/usr/bin/elf-owl"
install -m 0644 config/rules/cis-controls.yaml "$package_root/usr/share/elf-owl/cis-controls.yaml"
install -m 0644 packaging/devuan/elf-owl.yaml "$package_root/etc/elf-owl/elf-owl.yaml"
install -m 0640 packaging/devuan/elf-owl.conf "$package_root/etc/conf.d/elf-owl"
install -m 0755 openrc "$package_root/etc/init.d/elf-owl"
install -m 0644 LICENSE "$package_root/usr/share/doc/elf-owl/copyright"
install -d -m 0755 "$package_root/usr/share/doc/elf-owl/LICENSES"
install -m 0644 LICENSES/* "$package_root/usr/share/doc/elf-owl/LICENSES/"
install -m 0644 packaging/devuan/conffiles "$package_root/DEBIAN/conffiles"
sed -e "s/@VERSION@/$version/g" -e "s/@ARCH@/$deb_arch/g" \
	packaging/devuan/control.in > "$package_root/DEBIAN/control"

deb_file="dist/elf-owl_${version}_${deb_arch}.deb"
dpkg-deb --build --root-owner-group "$package_root" "$deb_file"
echo "Package created: $deb_file"
echo "Install with: sudo apt install ./$deb_file"
