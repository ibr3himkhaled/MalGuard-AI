# Nested Bubblewrap runtime profiles

The outer container seccomp policy is based on the Moby profile at
commit `a0fa70805f742f7da15b367770d802ea2a86c68b` (Apache-2.0), retaining its
default deny action and syscall/argument allowlist. It permits the syscall
families Bubblewrap needs while it creates the nested, unprivileged user/mount
namespace: `unshare`, `clone`, `mount`, `umount2`, `pivot_root`, and
`chroot`.

**The outer profile is not the final parser-worker policy.** Bubblewrap execs
the worker only after the namespace and mount setup is complete. At worker
startup, MalGuard stacks a second libseccomp filter that denies network sockets,
mount/namespace changes, namespace-creating `clone` flags, process inspection,
kernel instrumentation and host-administration syscalls. Ordinary thread
creation remains available; only `clone` calls requesting a new namespace are
denied. The live sandbox probe checks that `unshare(0)` and
`setns(-1, 0)` return `EPERM` after the worker filter is installed.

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


## Host namespace requirement and verification

The host must permit unprivileged user namespaces. Check
`/proc/sys/user/max_user_namespaces` is greater than zero and, on kernels
that expose `/proc/sys/kernel/unprivileged_userns_clone`, that it is enabled.
The installer performs these checks without changing sysctls.

The production worker pool runs its own Bubblewrap preflight and fails closed.
A successful AppArmor profile load does not prove that the Docker daemon or
host kernel permits nested user namespaces. See
`docs/deployment/WORKER_SANDBOX.md` for the required live analysis check.

The hosted GitHub Actions runner used during the initial implementation
returned `No permissions to create new namespace`; unit tests are not a
substitute for host integration verification.
