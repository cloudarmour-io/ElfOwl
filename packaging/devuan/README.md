# Devuan OpenRC package

For package installation, first startup, health checks, and troubleshooting,
see [`docs/runbooks/DEVUAN_OPENRC.md`](../../docs/runbooks/DEVUAN_OPENRC.md).

Build a native `.deb` on an amd64 or arm64 Devuan/Debian host with kernel BTF:

```sh
sudo apt install clang bpftool libbpf-dev make dpkg-dev ca-certificates
make deb
```

Install Go 1.25 or newer separately if your Devuan release's `golang` package
is older than the version in `go.mod` (currently Go 1.25). The
builder uses the host kernel's `/sys/kernel/btf/vmlinux` to make CO-RE eBPF
objects, then embeds them in the binary. It supports native amd64 and arm64;
cross builds are not supported by this helper.

Install and enable the service:

```sh
sudo apt install ./dist/elf-owl_0.1.0_$(dpkg --print-architecture).deb
sudoedit /etc/elf-owl/elf-owl.yaml
sudoedit /etc/conf.d/elf-owl
sudo rc-update add elf-owl default
sudo rc-service elf-owl start
```

The shipped config is host-only and leaves API pushing disabled. To use the
Owl API, set `OWL_API_ENDPOINT` and credentials in `/etc/conf.d/elf-owl`, then
set `agent.owl_api.push.enabled: true` in `/etc/elf-owl/elf-owl.yaml`. Keep
`/etc/conf.d/elf-owl` mode 0640 or stricter when it contains secrets. The
service runs as root because eBPF loading and host process enrichment require
privileged access. Its queue is stored in `/var/lib/elf-owl/queue`.

After changing config, run `sudo rc-service elf-owl restart`. Logs are written
to `/var/log/elf-owl/agent.log`; health and metrics listen on ports 9091 and
9090 by default.
