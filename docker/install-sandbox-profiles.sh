#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="$ROOT_DIR/docker/apparmor/malguard-bwrap"

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo --preserve-env=PATH bash "$0" "$@"
fi

if ! command -v apparmor_parser >/dev/null 2>&1; then
  echo "ERROR: apparmor_parser is required. Install AppArmor utilities first." >&2
  exit 1
fi

if [[ ! -r /proc/sys/user/max_user_namespaces ]] ||
   [[ "$(cat /proc/sys/user/max_user_namespaces)" -le 0 ]]; then
  echo "ERROR: the host does not permit user namespaces (user.max_user_namespaces)." >&2
  exit 1
fi

if [[ -r /proc/sys/kernel/unprivileged_userns_clone ]] &&
   [[ "$(cat /proc/sys/kernel/unprivileged_userns_clone)" != "1" ]]; then
  echo "ERROR: unprivileged user namespaces are disabled by kernel.unprivileged_userns_clone." >&2
  exit 1
fi

if [[ ! -r /sys/kernel/security/apparmor/profiles ]]; then
  echo "ERROR: AppArmor is not active or securityfs is not mounted." >&2
  exit 1
fi

if [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)" != "Y" ]]; then
  echo "ERROR: the host kernel has AppArmor disabled." >&2
  exit 1
fi

apparmor_parser --replace --write-cache "$PROFILE"

if ! grep -Fq 'malguard-bwrap (enforce)' /sys/kernel/security/apparmor/profiles; then
  echo "ERROR: malguard-bwrap did not load in enforce mode." >&2
  exit 1
fi

echo "Loaded AppArmor profile malguard-bwrap in enforce mode."
