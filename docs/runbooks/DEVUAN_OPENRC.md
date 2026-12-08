# Run ElfOwl on Devuan with OpenRC

This guide installs the native `.deb` package, prepares eBPF tracing filesystems,
starts ElfOwl with OpenRC, and diagnoses common startup issues. The package's
starter config runs in host-only mode and leaves API pushing disabled.

## 1. Check the VM

ElfOwl needs a supported amd64 or arm64 Linux kernel with BTF and eBPF support.
The service runs as root so it can load eBPF programs and read host process data.

```sh
uname -m
test -r /sys/kernel/btf/vmlinux && echo "kernel BTF is available" || echo "kernel BTF is missing"
grep -E 'debugfs|tracefs' /proc/filesystems
```

For amd64, `uname -m` should report `x86_64`; for arm64 it should report
`aarch64`. The BTF file must exist and be readable. The filesystem check should
list `debugfs` and `tracefs`.

## 2. Install the package

Copy the package to the Devuan VM, then install it as root. Substitute the
package filename you built if its version or architecture differs.

```sh
cd /tmp
sudo apt install ./elf-owl_0.1.0_amd64.deb
```

The first apt command without `sudo` will fail with a dpkg lock permission
error. `apt install -f ./package.deb` also installs it, but `-f` is not needed
for a normal local package install.

Install curl for the health check if it is not already present:

```sh
sudo apt install curl
```

## 3. Mount debugfs and tracefs

The eBPF tracepoint monitors need these kernel filesystems mounted. Create the
mount points and mount them now:

```sh
sudo mkdir -p /sys/kernel/debug /sys/kernel/tracing
mountpoint -q /sys/kernel/debug || sudo mount -t debugfs debugfs /sys/kernel/debug
mountpoint -q /sys/kernel/tracing || sudo mount -t tracefs tracefs /sys/kernel/tracing
```

Confirm both mounts:

```sh
mountpoint /sys/kernel/debug
mountpoint /sys/kernel/tracing
```

To mount them automatically at boot, add these entries to `/etc/fstab` (only
once):

```fstab
debugfs  /sys/kernel/debug    debugfs  defaults,nofail  0  0
tracefs  /sys/kernel/tracing  tracefs  defaults,nofail  0  0
```

If `mount` says the filesystem type is unknown, check `/proc/filesystems` and
the VM kernel configuration. If the VM host restricts mounting tracefs or
debugfs, the eBPF monitors cannot start in that VM.

## 4. Start ElfOwl

The package installs `/etc/elf-owl/elf-owl.yaml`, the rules file, and the
OpenRC service. Enable the service for future boots and start it now:

```sh
sudo rc-update add elf-owl default
sudo rc-service elf-owl start
sudo rc-service elf-owl status
```

The expected status is `started`. To confirm it is enabled at boot:

```sh
sudo rc-update show default | grep elf-owl
```

Use `sudo` for both OpenRC commands on Devuan systems where `/sbin` is not in a
regular user's `PATH`.

## 5. Verify health and logs

```sh
curl -i http://127.0.0.1:9091/health
curl -fsS http://127.0.0.1:9090/metrics | head
sudo tail -n 80 /var/log/elf-owl/agent.log
```

The health endpoint should return HTTP 200 and JSON containing
`"status":"healthy"`, `"ready":true`, and monitor states. With eBPF active,
the `monitors` object should show the enabled monitors as `true`.

The package writes stdout and stderr to `/var/log/elf-owl/agent.log`. Old fatal
lines remain in that file after a later successful restart, so check the newest
entries and timestamps. Follow new entries while restarting with:

```sh
sudo tail -f /var/log/elf-owl/agent.log
```

## 6. Configure evidence delivery

The packaged configuration sets `agent.owl_api.push.enabled: false`. In that
mode, the agent can be healthy without a real API endpoint or JWT token, but it
does not deliver evidence. Events are still placed in the durable queue, so
stop the service after a short local test if you are not configuring delivery;
otherwise the queue can grow under host activity.

To enable delivery, edit `/etc/conf.d/elf-owl` and set a real endpoint and JWT
token:

```sh
openssl rand -base64 32
openssl rand -base64 32
```

Paste the two different outputs into `/etc/conf.d/elf-owl` with your endpoint
and token:

```sh
OWL_API_ENDPOINT="https://your-owl-api.example.net"
OWL_JWT_TOKEN="your-token"
ELF_OWL_SIGNING_KEY="first-generated-value"
ELF_OWL_ENCRYPTION_KEY="second-generated-value"
```

Then edit `/etc/elf-owl/elf-owl.yaml` and change
`agent.owl_api.push.enabled` to `true`.
Protect the credentials and restart:

```sh
sudo chmod 0600 /etc/conf.d/elf-owl
sudo rc-service elf-owl restart
```

Afterward, health should show push attempts or successes as events are sent.
Keep stable signing and encryption keys across restarts so queued evidence
remains usable.

## 7. Diagnose common failures

### `status: stopped`

The service is not running yet. Start it with `sudo rc-service elf-owl start`.

### It says `started`, then `status: crashed`

OpenRC accepted the start request, but the process exited. Read the newest log
entries:

```sh
sudo tail -n 80 /var/log/elf-owl/agent.log
```

If the fatal error says `neither debugfs nor tracefs are mounted`, follow
section 3, then start the service again. A later `start-stop-daemon: no
matching processes found` when stopping a crashed service is expected because
the process has already exited.

### `curl: command not found`

Install it with `sudo apt install curl`, or skip the HTTP check and inspect the
service log.

### OpenRC prints a `udev is the name of a real and virtual service` warning

This can appear during dependency caching. Check the actual `rc-service`
status and agent log; the warning is not the same as the fatal eBPF startup
error.

### Logs warn about ephemeral keys or no JWT token

These warnings are expected with the package's push-disabled starter config.
Configure stable keys and a real token before enabling API pushing.

### Stop the agent

```sh
sudo rc-service elf-owl stop
```
