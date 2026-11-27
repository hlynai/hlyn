#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run tests, or any command, as an ordinary user of a systemd machine: systemd
# is pid 1, and the user `agent` (uid 1000) has a running user manager, so
# `systemd-run --user --scope -p Delegate=yes` works as on a Fedora or Ubuntu
# desktop (the cgroup tier, HL-17.25). The suite's own bed (linuxtest.sh) has
# no systemd: it is the fallback's.
#
#   tools/sdtest.sh tests/test_cgroup.py       pytest arguments, as agent
#   tools/sdtest.sh --sh 'CMD'                 a shell command, as agent
#
# The tree is copied into the container (never written back) and the native
# crates built there, as root, before the user's part. The container is
# privileged with a cgroup namespace of its own, which systemd needs to run
# as pid 1; it is removed on the way out.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
docker build -q -f "$root/tools/Dockerfile.linuxtest" -t hlyn-linuxtest "$root/tools" >/dev/null
docker build -q -f "$root/tools/Dockerfile.sdtest" -t hlyn-sdtest "$root/tools" >/dev/null

if [ "${1:-}" = "--sh" ]; then
    shift
    run="$*"
else
    run="python3 -m pytest -vv -rA -p no:cacheprovider ${*:-tests/test_cgroup.py}"
fi

box=$(docker run -d --privileged --cgroupns private -v "$root":/work:ro -v hlyn-cargo:/usr/local/cargo/registry \
      hlyn-sdtest)
trap 'docker rm -f "$box" >/dev/null' EXIT INT TERM

# systemd up (degraded is fine: some units can't start in a container).
docker exec "$box" sh -c 'systemctl is-system-running --wait >/dev/null 2>&1 || true'
docker exec "$box" sh -c "
set -e
mkdir /w && (cd /work && tar --exclude=./.git --exclude=./OpenAPPA-main -cf - .) | tar -xf - -C /w
cd /w && rm -rf native/target native/report/target src/hlyn/core/*.so
(cd native && cargo build -q --release) && (cd native/report && cargo build -q --release)
chown -R agent:agent /w
loginctl enable-linger agent
for _ in \$(seq 100); do [ -S /run/user/1000/systemd/private ] && break; sleep 0.1; done
# Its socket comes before its slices have their controllers (measured: the
# first scope got none); wait for it to say it is running.
runuser -u agent -- env XDG_RUNTIME_DIR=/run/user/1000 systemctl --user is-system-running --wait >/dev/null || true
"
exec docker exec -u agent -w /w -e PYTHONPATH=/w/src -e PYTHONDONTWRITEBYTECODE=1 \
    -e XDG_RUNTIME_DIR=/run/user/1000 -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$box" sh -c "
echo \"== kernel \$(uname -r), \$(python3 -V), \$(systemctl --version | head -1), uid \$(id -u), \
user manager \$(systemctl --user is-system-running 2>&1)\"
$run"
