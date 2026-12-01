#!/bin/sh
# Records what the pinned CNI plugins do (ADR 0058, step 1) into
# node/tests/testdata/cni/<case>.json: each case runs as root in a network
# namespace and mount namespace of its own (a tmpfs on /run, sysfs mounted
# again), so nothing reaches the machine's own interfaces, rules, or files.
#
#   sh scripts/cni-record.sh [CASE...]      every case when none is named
#
# With CNI_CHECK set, nothing is written: each case runs through
# armada-node's chain instead (ADR 0058, step 4) and must give its recording,
# step by step, but for armada-node removing the masquerade chain of a
# container whose namespace was gone. CNI_CHECK=armada runs every step in armada-node;
# plugins-then-armada attaches with the plugins and releases with
# armada-node, armada-then-plugins the reverse.
#
# Needs root through sudo, iptables, and the plugins' release tarball, taken
# from .cache/runtime (make runtime-bundle) or downloaded and checked against
# pack/lock.json.
set -eu
cd "$(dirname "$0")/.."
OUT=node/tests/testdata/cni
arch=$(uname -m)
case "$arch" in
x86_64) arch=amd64 ;;
aarch64) arch=arm64 ;;
*) echo "cni-record: unsupported architecture $arch" >&2; exit 1 ;;
esac
sum=$(jq -r --arg a "$arch" '.artifacts[] | select(.name == "cni-plugins") | .sha256[$a]' pack/lock.json)
url=$(jq -r --arg a "$arch" '.artifacts[] | select(.name == "cni-plugins") | .url | gsub("\\{arch\\}"; $a)' pack/lock.json)
version=$(jq -r '.artifacts[] | select(.name == "cni-plugins") | .version' pack/lock.json)
mkdir -p .cache/runtime
tgz=.cache/runtime/$sum
if [ ! -s "$tgz" ]; then
	curl -fsSL --proto '=https' -o "$tgz.part" "$url"
	mv "$tgz.part" "$tgz"
fi
echo "$sum  $tgz" | sha256sum -c --quiet -
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/cni"
tar -C "$work/cni" -xzf "$tgz" ./bridge ./host-local ./loopback ./portmap ./firewall

bin=$(cargo test --locked -p armada-agent --lib --no-run --message-format=json 2>/dev/null |
	jq -r 'select(.reason == "compiler-artifact" and .target.name == "armada_agent" and .profile.test == true) | .executable' | tail -n 1)
[ -x "$bin" ] || { echo "cni-record: no armada-agent test binary" >&2; exit 1; }

cases=${*:-first no-mtu many full host-port netns-gone teardown-twice setup-at}
check=${CNI_CHECK:-}
mkdir -p "$OUT"
for c in $cases; do
	out=$PWD/$OUT/$c.json
	want=
	[ -z "$check" ] || { out=$work/$c.json; want=$PWD/$OUT/$c.json; }
	# The log is the caller's file, written as the caller.
	# shellcheck disable=SC2024
	sudo env ARMADA_CNI_RECORD_CASE="$c" ARMADA_CNI_RECORD_OUT="$out" \
		ARMADA_CNI_RECORD_BACKEND="$check" ARMADA_CNI_RECORD_WANT="$want" \
		ARMADA_CNI_PLUGINS="$work/cni" BIN="$bin" \
		unshare --net --mount sh -c '
			mount --make-rprivate /
			mount -t tmpfs -o mode=0755 tmpfs /run
			mount -t sysfs sysfs /sys
			exec "$BIN" supervisor::cni_record::record_cni_plugins --exact --ignored --test-threads=1 -q
		' >"$work/log" 2>&1 || { cat "$work/log" >&2; echo "cni-record: case $c failed" >&2; exit 1; }
	sudo chown "$(id -u):$(id -g)" "$out"
	if [ -n "$check" ]; then
		echo "as recorded: $c ($check)"
		continue
	fi
	echo "recorded $c"
done
[ -z "$check" ] || exit 0
printf '{"cni-plugins": "%s", "sha256": "%s", "kernel": "%s", "iptables": "%s"}\n' \
	"$version" "$sum" "$(uname -r)" "$(iptables --version)" >"$OUT/meta.json"
