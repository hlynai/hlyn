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

# --pids-limit, as tools/linuxtest.sh sets it: a runaway test fails in the bed.
box=$(docker run -d --label hlyn-sdtest --pids-limit 4096 --privileged --cgroupns private -v "$root":/work:ro -v hlyn-cargo:/usr/local/cargo/registry \
      hlyn-sdtest)
trap 'docker rm -f "$box" >/dev/null' EXIT INT TERM

# Each root exec first leaves the container's root cgroup (OUT): a process
# there keeps systemd from turning controllers on below it (cgroup v2: a
# namespace's root is not exempt from "no internal processes"), and an exec
# waiting for systemd's boot sat there just as systemd did it, so now and then
# the user manager got no memory or pids (found 2026-11-28: with an exec held
# there through boot, 6 of 6 got none; moved out, 3 of 3 got them at once).
OUT='mkdir -p /sys/fs/cgroup/bed-exec && echo $$ > /sys/fs/cgroup/bed-exec/cgroup.procs'
# systemd up (degraded is fine: some units can't start in a container).
docker exec "$box" sh -c "$OUT; systemctl is-system-running --wait >/dev/null 2>&1 || true"
docker exec "$box" sh -c "
set -e
$OUT
mkdir /w && (cd /work && tar --exclude=./.git --exclude=./OpenAPPA-main -cf - .) | tar -xf - -C /w
cd /w && rm -rf native/target native/report/target src/hlyn/core/*.so
(cd native && cargo build -q --release) && (cd native/report && cargo build -q --release)
chown -R agent:agent /w
loginctl enable-linger agent
for _ in \$(seq 100); do [ -S /run/user/1000/systemd/private ] && break; sleep 0.1; done
# Its socket comes before its slices have their controllers (measured: the
# first scope got none); wait for it to say it is running.
runuser -u agent -- env XDG_RUNTIME_DIR=/run/user/1000 systemctl --user is-system-running --wait >/dev/null || true
# And until its service has memory and pids: measured, now and then in this
# container, the user's scopes came without them for a whole run.
U=/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service
ready() { grep -q memory \$U/cgroup.controllers && grep -q pids \$U/cgroup.controllers; }
for _ in \$(seq 100); do ready && break; sleep 0.1; done
# If they still didn't come (the cause above, or another), systemd is asked to
# apply its tree again, from a fresh user manager; still none: the bed refuses
# to run, rather than run the tests where they can't pass.
if ! ready; then
    echo \"sdtest: the user manager came without memory and pids [\$(cat \$U/cgroup.controllers)]; reloading systemd, restarting it\" >&2
    systemctl daemon-reload
    systemctl restart user@1000.service
    for _ in \$(seq 100); do ready && break; sleep 0.1; done
fi
ready || { echo \"sdtest: still no memory and pids for the user manager [\$(cat \$U/cgroup.controllers)]: not a systemd desktop's state; run again\" >&2; exit 3; }
# A desktop's app.slice always holds a running app: with it empty between
# tests, systemd here now and then handed a new scope no controllers at all
# (measured: \"its slice hands down: nothing\"). One app, as a desktop has.
runuser -u agent -- env XDG_RUNTIME_DIR=/run/user/1000 systemd-run --user --quiet --unit=bed-app \
    -p MemoryAccounting=yes -p TasksAccounting=yes sleep infinity
"
# Not exec: the trap above must run to remove the container (an exec
# skipped it, and every run left a container behind: 2026-11-27).
status=0
# What the bed has (tests/conftest.py): an ordinary user with systemd's user
# manager, so the cgroup tier, the namespace count and namespaces.
docker exec -u agent -w /w -e PYTHONPATH=/w/src -e PYTHONDONTWRITEBYTECODE=1 \
    -e HLYN_BED_HAS="${HLYN_BED_HAS-seal,cgroup,nproc,namespaces,quiet}" \
    -e XDG_RUNTIME_DIR=/run/user/1000 -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$box" sh -c "
echo \"== kernel \$(uname -r), \$(python3 -V), \$(systemctl --version | head -1), uid \$(id -u), \
user manager \$(systemctl --user is-system-running 2>&1), \
its controllers [\$(cat /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/cgroup.controllers)]\"
$run" || status=$?
exit "$status"
