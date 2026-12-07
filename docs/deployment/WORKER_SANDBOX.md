# Linux worker sandbox deployment gate

**Status: Draft — host integration verification is mandatory before production use.**

MalGuard's Linux production worker mode uses Bubblewrap with private user,
network, IPC and PID namespaces. It is intentionally fail-closed: the worker
pool preflights namespace creation before becoming available. A host that
cannot create the namespace must not run production analysis workers.

## Host requirements

- Linux with unprivileged user namespaces enabled.
- AppArmor active with ABI 4.0 support for the supplied `userns create`
  profile rule (Ubuntu 24.04 or a compatible distribution).
- Docker Engine/Compose with support for custom seccomp and AppArmor profiles
  and `systempaths=unconfined`.
- Bubblewrap available in the MalGuard image.
- The host kernel and Docker daemon must allow the container to create the
  nested user, mount, PID, IPC and network namespaces.
- The API's data, uploads, quarantine, retention, reports, logs and any SQLite
  database file must resolve inside `/srv/data`. The worker sandbox masks that
  mount; startup fails closed when any of these private paths is configured
  elsewhere. Set `MALGUARD_DATA_DIR=/srv/data` and use the Compose paths for
  upload, quarantine, retention, reports and logs. A remote database DSN has no
  local database file, but all local credential/session stores must still live
  under `/srv/data`.

The installer checks AppArmor and obvious user-namespace sysctl blockers. It
does not change host sysctls or weaken Docker's default isolation.

## Install the host AppArmor profile

From the repository root on the Docker host:

```bash
sudo apt-get install -y apparmor apparmor-utils
sudo bash docker/install-sandbox-profiles.sh
```

The installer must report that `malguard-bwrap` is loaded in enforce mode.
Then inspect the resolved Compose config and start MalGuard:

```bash
docker compose config
docker compose up -d --build
docker compose ps
docker compose logs --tail=200 malguard
```

Do not proceed if Compose cannot resolve the seccomp file or AppArmor profile,
or if the service fails its startup preflight. Do not use
`--privileged`, add host `CAP_SYS_ADMIN`, or disable seccomp/AppArmor.

## Required verification

1. Confirm `/proc/sys/user/max_user_namespaces` is greater than zero.
2. Where `/proc/sys/kernel/unprivileged_userns_clone` exists, confirm it is
   enabled.
3. Confirm `docker compose config` shows `apparmor=malguard-bwrap`,
   `seccomp=./docker/seccomp-bubblewrap.json` and
   `systempaths=unconfined`.
4. Confirm service logs report a successful worker pool startup. The pool
   refuses to start when Bubblewrap cannot create the configured namespaces.
5. Upload one known benign test sample and verify that it reaches a terminal
   analysis result and that the API remains healthy.
6. Run the live, non-destructive worker isolation probe from inside the
   production container:

   ```bash
   docker compose exec -T malguard python -m malguard.execution.sandbox_probe
   ```

   It launches a short-lived worker with the same Bubblewrap command builder and
   seccomp installer used for analysis. The JSON report must contain
   `"passed": true` and every check must be `true`. It verifies namespace
   startup, read-only sample access, hidden host data, isolated writable worker
   tmpfs, API secret/database URL isolation, AppArmor enforce mode, active
   seccomp filters, `no_new_privs`, blocked network-socket syscalls, and
   distinct user, network, IPC, PID and mount namespace identities compared
   with the API process. The probe creates uniquely named benign files under
   the configured upload and
   data directories using exclusive creation, checks that the host sentinel is
   unchanged after the worker exits, and removes only the files it created.
   It does not submit an analysis or replace the end-to-end check below.
7. Upload one known benign test sample through the normal API and verify that
   it reaches a terminal analysis result while the API remains healthy.
8. Repeat after Docker, kernel, AppArmor or seccomp policy updates.

## Known CI limitation

The GitHub-hosted Docker runner used for the initial PR #1 security run refused
the Bubblewrap probe with:

```text
bwrap: No permissions to create new namespace, likely because the kernel does not allow non-privileged user namespaces.
```

Therefore GitHub-hosted CI cannot currently certify the nested namespace
integration. Passing unit tests only proves argument construction, path mapping
and fail-closed behaviour. This gate must remain open until the target Linux
Docker host completes the checks above. Do not describe the production worker
sandbox as verified before then.

## Boundary and limitations

Bubblewrap is not a VM. The worker shares the host kernel and Docker runtime.
A kernel/runtime escape is outside this boundary. Windows development mode
continues to use process supervision without Linux namespace isolation.
