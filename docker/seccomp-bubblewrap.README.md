# Nested Bubblewrap runtime profiles

The seccomp policy is based on the Moby profile at commit
`a0fa70805f742f7da15b367770d802ea2a86c68b` (Apache-2.0), retaining its default
deny action and existing syscall/argument allowlist. It adds only the syscall
families needed for Bubblewrap's nested, unprivileged user/mount namespace:
`unshare`, `clone`, `mount`, `umount2`, `pivot_root`, and `chroot`.

The kernel still enforces the capabilities scoped to the nested user namespace.
The outer container keeps `cap_drop: ALL` and `no-new-privileges`; it receives
no host `CAP_SYS_ADMIN`.

Docker normally masks system paths under `/proc`, preventing Bubblewrap from
mounting its own procfs. Compose therefore uses `systempaths=unconfined`.
This is paired with an AppArmor profile in enforce mode that denies writes to
`/proc/sys`, `/sys`, firmware, and kernel security interfaces. The root
filesystem remains read-only.

Install the host policy once on a supported Linux Docker host (Ubuntu 24.04+
with AppArmor ABI 4.0):

```bash
sudo apt-get install -y apparmor apparmor-utils
bash docker/install-sandbox-profiles.sh
docker compose up -d --build
```

The installer fails closed when AppArmor is unavailable or the profile did not
load in enforce mode. Do not substitute `seccomp=unconfined`,
`apparmor=unconfined`, `--privileged`, or host capabilities.
