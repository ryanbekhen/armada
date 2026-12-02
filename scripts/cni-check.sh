#!/bin/sh
# Checks armada-node's container network chain against the recordings of
# the pinned CNI plugins (ADR 0058) in node/tests/testdata/cni/<case>.json:
# each case runs as root in a network namespace and mount namespace of its
# own (a tmpfs on /run, sysfs mounted again), so nothing reaches the
# machine's own interfaces, rules, or files, and must give its recording
# step by step, but for armada-node removing the masquerade chain of a
# container whose namespace was gone. The recordings are goldens: the
# plugins left the runtime pack, and nothing writes them again.
#
#   sh scripts/cni-check.sh [CASE...]      every case when none is named
#
# Needs root through sudo and iptables.
set -eu
cd "$(dirname "$0")/.."
DIR=node/tests/testdata/cni

bin=$(cargo test --locked -p armada-agent --lib --no-run --message-format=json 2>/dev/null |
	jq -r 'select(.reason == "compiler-artifact" and .target.name == "armada_agent" and .profile.test == true) | .executable' | tail -n 1)
[ -x "$bin" ] || { echo "cni-check: no armada-agent test binary" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cases=${*:-first no-mtu many full host-port netns-gone teardown-twice setup-at}
for c in $cases; do
	# The log is the caller's file, written as the caller.
	# shellcheck disable=SC2024
	sudo env ARMADA_CNI_CHECK_CASE="$c" ARMADA_CNI_CHECK_WANT="$PWD/$DIR/$c.json" BIN="$bin" \
		unshare --net --mount sh -c '
			mount --make-rprivate /
			mount -t tmpfs -o mode=0755 tmpfs /run
			mount -t sysfs sysfs /sys
			exec "$BIN" supervisor::cni_check::cni_as_recorded --exact --ignored --test-threads=1 -q
		' >"$work/log" 2>&1 || { cat "$work/log" >&2; echo "cni-check: case $c failed" >&2; exit 1; }
	echo "as recorded: $c"
done
