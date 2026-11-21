#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Install tools/pre-commit as this checkout's pre-commit hook (a link, so it
# stays current). Touches only this repository's .git/hooks.
set -eu
root=$(git rev-parse --show-toplevel)
hooks=$(git -C "$root" rev-parse --git-path hooks)
case $hooks in /*) ;; *) hooks="$root/$hooks" ;; esac
mkdir -p "$hooks"
ln -sf "$root/tools/pre-commit" "$hooks/pre-commit"
echo "installed: $hooks/pre-commit -> tools/pre-commit"
