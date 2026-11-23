#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run a command as an ordinary user under a real systemd user manager, with
# this tree's native libraries built for Linux: the machine a delegated cgroup
# needs (systemd-run --user --scope -p Delegate=yes). The container runs
# systemd as pid 1 (privileged, its own cgroup namespace) and is removed after.
#
#   tools/systemdtest.sh 'CMD'     run CMD as uid 1000 (user "ubuntu"), with
#                                  PYTHONPATH set to this tree's src and the
#                                  user bus in the environment
#
# Heavy tests keep the backstops: the container itself has --pids-limit and
# --memory, so a runaway inside can't take the Docker VM down.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
name="hlyn-systemdtest-$$"
out=$(mktemp -d)
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$out"' EXIT INT TERM

docker build -q -f "$root/tools/Dockerfile.linuxtest" -t hlyn-linuxtest "$root/tools" >/dev/null
docker build -q -f "$root/tools/Dockerfile.systemdtest" -t hlyn-systemdtest "$root/tools" >/dev/null

# The native libraries, built from this tree in the Rust image.
docker run --rm -v "$root":/work:ro -v hlyn-cargo:/usr/local/cargo/registry -v "$out":/out \
    hlyn-linuxtest sh -c '
set -e
mkdir -p /w /out/tree && cd /work
tar --exclude=./.git --exclude=./OpenAPPA-main --exclude=./archive -cf - src native | tar -xf - -C /w
(cd /w/native && cargo build -q --release) && (cd /w/native/report && cargo build -q --release)
cp -R /w/src /out/tree/
mkdir -p /out/tree/native/target/release /out/tree/native/report/target/release
cp /w/native/target/release/libhlyn.so /out/tree/native/target/release/
cp /w/native/report/target/release/libhlyn_report.so /out/tree/native/report/target/release/
chmod -R a+rX /out/tree'

docker run -d --name "$name" --privileged --cgroupns private --pids-limit 1000 --memory 2g \
    -v "$out/tree":/mnt/tree:ro -v "$root/tests":/mnt/tests:ro hlyn-systemdtest >/dev/null
# Copied in, not used from the mount: Docker Desktop shares host folders as
# "fakeowner" mounts, and Landlock grants there don't match (hlyn's report
# library was refused at preload). tools/linuxtest.sh copies for the same reason.
docker exec "$name" sh -c 'cp -R /mnt/tree /h && cp -R /mnt/tests /tests && chmod -R a+rX /h /tests'
# Wait for systemd, then give uid 1000 a user manager that outlives logins.
i=0
until docker exec "$name" systemctl is-system-running --wait >/dev/null 2>&1 \
      || [ "$(docker exec "$name" systemctl is-system-running 2>/dev/null)" = degraded ]; do
    i=$((i + 1)); [ $i -lt 60 ] || { echo "systemdtest: systemd did not start" >&2; exit 1; }
    sleep 0.5
done
docker exec "$name" loginctl enable-linger ubuntu
i=0
until docker exec "$name" test -S /run/user/1000/systemd/private; do
    i=$((i + 1)); [ $i -lt 60 ] || { echo "systemdtest: no user manager for uid 1000" >&2; exit 1; }
    sleep 0.5
done
echo "== $(docker exec "$name" sh -c 'echo kernel $(uname -r), $(systemctl --version | head -1), delegated: $(cat /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/cgroup.controllers)')"
docker exec -u ubuntu -w /home/ubuntu \
    -e XDG_RUNTIME_DIR=/run/user/1000 -e DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
    -e HOME=/home/ubuntu -e PYTHONPATH=/h/src -e PYTHONDONTWRITEBYTECODE=1 \
    "$name" sh -c "${1:?usage: tools/systemdtest.sh 'CMD'}"
