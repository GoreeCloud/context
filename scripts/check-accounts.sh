#!/bin/sh
# Runs the lab checks with a separate account for each job, inside an empty,
# throwaway container without a network. Nothing is created on this machine
# except a temporary image, which is removed afterwards.
# Usage: scripts/check-accounts.sh [podman|docker]
set -eu
engine=${1:-podman}
cd "$(dirname "$0")/.."
image=localhost/gc-context-empty:$$
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"; "$engine" rmi -f "$image" >/dev/null 2>&1 || true' EXIT
CGO_ENABLED=0 go test -c -o "$dir/lab.test" ./internal/lab
chmod 755 "$dir" "$dir/lab.test"
tar -c -f "$dir/empty.tar" -T /dev/null
"$engine" import "$dir/empty.tar" "$image" >/dev/null
"$engine" run --rm --network none --read-only --tmpfs /tmp:mode=1777 \
  --security-opt no-new-privileges --cap-drop all \
  --cap-add setuid --cap-add setgid --cap-add chown --cap-add dac_override --cap-add fowner --cap-add kill \
  -v "$dir/lab.test:/lab.test:ro" -e GC_CONTEXT_DISPOSABLE_CONTAINER=yes \
  "$image" /lab.test -test.v -test.run '^TestSeparateAccounts$'
