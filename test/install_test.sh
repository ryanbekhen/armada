#!/bin/sh
# Tests install.sh against a fake release served from a local directory.
# Run from the repository root on Linux: sh test/install_test.sh
set -eu

ROOT=$(pwd)
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT

VERSION=v0.0.1-test
ARCH=amd64
case "$(uname -m)" in aarch64 | arm64) ARCH=arm64 ;; esac
ARCHIVE="armada_${VERSION#v}_linux_${ARCH}.tar.gz"

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

# make_release DIR: a release with fake binaries and the systemd units.
make_release() {
	rel="$1/$VERSION"
	mkdir -p "$rel" "$1/src/deploy"
	for bin in armada armadad; do
		printf '#!/bin/sh\necho "%s %s (fake)"\n' "$bin" "$VERSION" >"$1/src/$bin"
		chmod 755 "$1/src/$bin"
	done
	cp -R "$ROOT/deploy/systemd" "$1/src/deploy/"
	tar -czf "$rel/$ARCHIVE" -C "$1/src" armada armadad deploy
	(cd "$rel" && sha256sum "$ARCHIVE" >checksums.txt)
}

# install_from DIR NAME [VAR=value...]: runs install.sh into $WORK/NAME.
install_from() {
	dir=$1
	name=$2
	shift 2
	mkdir -p "$WORK/$name/units" "$WORK/$name/needrestart"
	env ARMADA_VERSION="$VERSION" ARMADA_DOWNLOAD_BASE="file://$dir" \
		ARMADA_PREFIX="$WORK/$name/prefix" ARMADA_SYSTEMD_DIR="$WORK/$name/units" \
		ARMADA_NEEDRESTART_DIR="$WORK/$name/needrestart" \
		"$@" sh "$ROOT/install.sh" >"$WORK/$name.log" 2>&1
}

# A good release installs the binary and units.
make_release "$WORK/good"
install_from "$WORK/good" good || {
	cat "$WORK/good.log"
	fail "good release was rejected"
}
[ -x "$WORK/good/prefix/bin/armada" ] || fail "client not installed"
[ -x "$WORK/good/prefix/bin/armadad" ] || fail "daemon not installed"
grep -q "Checksum verified" "$WORK/good.log" || fail "checksum not reported"
grep -q "$WORK/good/prefix/bin/armadad server" "$WORK/good/units/armada-server.service" ||
	fail "unit does not point at the installed binary"
grep -q "$WORK/good/prefix/bin/armadad runtime" "$WORK/good/units/armada-runtime.service" ||
	fail "runtime unit not installed"
grep -q "$WORK/good/prefix/bin/armadad kv" "$WORK/good/units/armada-kv.service" ||
	fail "armada-kv unit not installed"
[ ! -e "$WORK/good/units/armada-etcd.service" ] || fail "etcd unit installed"

# A server still on etcd is refused (ADR 0057): it takes v0.1.0-beta.4 first.
mkdir -p "$WORK/onetcd/data/etcd"
if install_from "$WORK/good" onetcd ARMADA_DATA_DIR="$WORK/onetcd/data"; then
	fail "a server still on etcd was upgraded"
fi
grep -q "upgrade it to v0.1.0-beta.4" "$WORK/onetcd.log" || fail "the refusal does not say to go through v0.1.0-beta.4"
[ ! -e "$WORK/onetcd/prefix/bin/armadad" ] || fail "a server still on etcd got the binary"
# One whose state moved (kv/ beside etcd.moved/ or a leftover etcd/) is not.
mkdir -p "$WORK/moved/data/etcd" "$WORK/moved/data/kv"
install_from "$WORK/good" moved ARMADA_DATA_DIR="$WORK/moved/data" || fail "a moved server was refused"
[ "$(stat -c %a "$WORK/good/prefix/bin/armadad")" = 755 ] || fail "binary mode"
# armada and armadad are separate files.
[ ! -L "$WORK/good/prefix/bin/armada" ] || fail "armada is a link"
grep -q "armada $VERSION (fake)" "$WORK/good/prefix/bin/armada" || fail "armada is not the client"

# needrestart leaves Armada's services alone: the same file armadad upgrade
# writes (daemon/src/commands/upgrade.rs), where needrestart is installed.
# shellcheck disable=SC2016 # a literal line of the file
grep -qxF '$nrconf{override_rc}{qr(^armada-)} = 0;' "$WORK/good/needrestart/armada.conf" ||
	fail "needrestart setting not written"
[ "$(stat -c %a "$WORK/good/needrestart/armada.conf")" = 644 ] || fail "needrestart setting mode"
install_from "$WORK/good" nonr ARMADA_NEEDRESTART_DIR="$WORK/nonr/absent" || fail "install without needrestart failed"
[ ! -e "$WORK/nonr/absent" ] || fail "needrestart directory created"

# A fresh machine is told to set up; one already set up, to restart.
grep -q "Next: sudo armadad init" "$WORK/good.log" || fail "fresh install: no set-up hint"
mkdir -p "$WORK/upgrade/data"
printf '{}' >"$WORK/upgrade/data/agent.json"
install_from "$WORK/good" upgrade ARMADA_DATA_DIR="$WORK/upgrade/data" || {
	cat "$WORK/upgrade.log"
	fail "upgrade install failed"
}
grep -q "already runs Armada: 'sudo systemctl restart armada-" "$WORK/upgrade.log" || fail "upgrade: no restart hint: $(cat "$WORK/upgrade.log")"
if grep -q "Next: sudo armadad init" "$WORK/upgrade.log"; then fail "upgrade: told to init a machine that runs Armada"; fi

# The client alone: no daemon, no units.
install_from "$WORK/good" client ARMADA_CLIENT_ONLY=1 || {
	cat "$WORK/client.log"
	fail "client-only install failed"
}
[ -x "$WORK/client/prefix/bin/armada" ] || fail "client-only: client not installed"
[ ! -e "$WORK/client/prefix/bin/armadad" ] || fail "client-only: daemon installed"
[ ! -e "$WORK/client/units/armada-server.service" ] || fail "client-only: units installed"
[ ! -e "$WORK/client/needrestart/armada.conf" ] || fail "client-only: needrestart setting written"
# A release from before the client archive: the client comes from the full one.
[ ! -L "$WORK/client/prefix/bin/armada" ] || fail "client-only: armada is a link"
grep -q "armada $VERSION (fake)" "$WORK/client/prefix/bin/armada" || fail "client-only: not the client from the full archive"

# With a client archive, the client alone comes from it (a few MB, not the
# daemon's archive), and replaces the link a full install left.
CLIENT_ARCHIVE="armada-client_${VERSION#v}_linux_${ARCH}.tar.gz"
mkdir -p "$WORK/withclient/src"
cp -R "$WORK/good/$VERSION" "$WORK/withclient/"
printf '#!/bin/sh\necho "armada %s (client archive)"\n' "$VERSION" >"$WORK/withclient/src/armada"
chmod 755 "$WORK/withclient/src/armada"
tar -czf "$WORK/withclient/$VERSION/$CLIENT_ARCHIVE" -C "$WORK/withclient/src" armada
(cd "$WORK/withclient/$VERSION" && sha256sum "$ARCHIVE" "$CLIENT_ARCHIVE" >checksums.txt)
install_from "$WORK/withclient" client2 ARMADA_CLIENT_ONLY=1 || {
	cat "$WORK/client2.log"
	fail "client-only install from the client archive failed"
}
grep -q "client archive" "$WORK/client2/prefix/bin/armada" || fail "client-only: did not use the client archive"

# A full install over the link v0.1.0-alpha.35 left as armada puts the client
# binary back.
rm -f "$WORK/good/prefix/bin/armada"
ln -s armadad "$WORK/good/prefix/bin/armada"
install_from "$WORK/withclient" good || fail "full install over a link failed"
[ ! -L "$WORK/good/prefix/bin/armada" ] || fail "full install: armada is still a link"
grep -q "armada $VERSION (fake)" "$WORK/good/prefix/bin/armada" || fail "full install: armada is not the client"

# An archive without the daemon is refused for a full install.
mkdir -p "$WORK/nodaemon/$VERSION" "$WORK/nodaemon/src"
cp "$WORK/good/src/armada" "$WORK/nodaemon/src/"
tar -czf "$WORK/nodaemon/$VERSION/$ARCHIVE" -C "$WORK/nodaemon/src" armada
(cd "$WORK/nodaemon/$VERSION" && sha256sum "$ARCHIVE" >checksums.txt)
if install_from "$WORK/nodaemon" nodaemon; then fail "archive without armadad installed"; fi
grep -q "does not contain the armadad binary" "$WORK/nodaemon.log" || fail "nodaemon: wrong error"

# A tampered archive is refused and nothing is installed.
make_release "$WORK/tampered"
printf 'x' >>"$WORK/tampered/$VERSION/$ARCHIVE"
if install_from "$WORK/tampered" tampered; then fail "tampered archive installed"; fi
grep -q "checksum mismatch" "$WORK/tampered.log" || fail "tampered: wrong error: $(cat "$WORK/tampered.log")"
[ ! -e "$WORK/tampered/prefix/bin/armada" ] || fail "tampered binary left behind"
[ ! -e "$WORK/tampered/prefix/bin/armadad" ] || fail "tampered daemon left behind"

# An archive missing from the checksum file is refused.
make_release "$WORK/unlisted"
: >"$WORK/unlisted/$VERSION/checksums.txt"
if install_from "$WORK/unlisted" unlisted; then fail "unlisted archive installed"; fi
grep -q "not listed" "$WORK/unlisted.log" || fail "unlisted: wrong error"

# Only release tags are accepted as versions.
for bad in 'v1.2' '1.2.3' 'v1.2.3;id' 'v1.2.3/../../x' 'latest-ish'; do
	if install_from "$WORK/good" badver ARMADA_VERSION="$bad"; then fail "version '$bad' accepted"; fi
	grep -q "invalid version" "$WORK/badver.log" || fail "version '$bad': wrong error"
done

# Plain HTTP downloads are not allowed.
if install_from "$WORK/good" http ARMADA_DOWNLOAD_BASE="http://127.0.0.1:1"; then fail "http download allowed"; fi

# Requiring a signature without cosign fails.
if ! command -v cosign >/dev/null 2>&1; then
	if install_from "$WORK/good" nosig ARMADA_REQUIRE_SIGNATURE=1; then fail "installed without a required signature"; fi
	grep -q "cosign is not installed" "$WORK/nosig.log" || fail "nosig: wrong error"
fi

# Arguments are refused before anything is downloaded: setting up is manual.
mkdir -p "$WORK/args/units"
if env ARMADA_VERSION="$VERSION" ARMADA_DOWNLOAD_BASE="file://$WORK/good" ARMADA_PREFIX="$WORK/args/prefix" \
	ARMADA_SYSTEMD_DIR="$WORK/args/units" sh "$ROOT/install.sh" init >"$WORK/args.log" 2>&1; then
	fail "install.sh accepted arguments"
fi
grep -q "takes no arguments" "$WORK/args.log" || fail "args: wrong error"
[ ! -e "$WORK/args/prefix/bin/armadad" ] || fail "args: installed anyway"

# The newest pre-release by version, whatever order the API lists them in.
eval "$(sed -n '/^newest() {/,/^}/p' install.sh)"
got=$(printf 'v0.1.0-alpha.9\nv0.1.0-alpha.5\nv0.1.0-alpha.10\nnot-a-release\nv0.1.0-alpha.4\n' | newest)
[ "$got" = v0.1.0-alpha.10 ] || fail "newest: got $got, want v0.1.0-alpha.10"
got=$(printf 'v0.2.0-alpha.1\nv0.1.0-beta.2\nv0.1.0-alpha.11\n' | newest)
[ "$got" = v0.2.0-alpha.1 ] || fail "newest: got $got, want v0.2.0-alpha.1"
# The latest release: a stable one before newer pre-releases, else the
# newest pre-release.
eval "$(sed -n '/^latest_of() {/,/^}/p' install.sh)"
got=$(printf 'v0.3.0-alpha.1\nv0.2.0\nv0.10.0\nv0.2.1-rc.1\n' | latest_of)
[ "$got" = v0.10.0 ] || fail "latest_of: got $got, want v0.10.0"
got=$(printf 'v0.1.0-alpha.9\nv0.1.0-alpha.10\n' | latest_of)
[ "$got" = v0.1.0-alpha.10 ] || fail "latest_of: got $got, want v0.1.0-alpha.10"

echo "install.sh: all tests passed"
