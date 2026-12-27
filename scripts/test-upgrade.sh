#!/bin/sh
# Dry-run behaviour tests for lucky-openwrt-upgrade.sh using stub commands.
# Nothing is installed and /usr/bin/lucky is never touched.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SCRIPT="$ROOT/lucky-openwrt-upgrade.sh"
TMP=$(mktemp -d /tmp/lucky-upgrade-test.XXXXXX)
trap 'rm -rf "$TMP"' EXIT INT TERM

mkdir -p "$TMP/bin" "$TMP/release"
REAL_SHA256SUM=$(command -v sha256sum)
cat > "$TMP/bin/id" <<'EOF'
#!/bin/sh
echo 0
EOF
cat > "$TMP/bin/wget" <<'EOF'
#!/bin/sh
out=''
while [ "$#" -gt 0 ]; do
	case "$1" in
		-O) out="$2"; shift 2 ;;
		*) url="$1"; shift ;;
	esac
done
[ -n "$out" ] || exit 1
name="${url##*/}"
[ -f "$MOCK_RELEASE/$name" ] || exit 1
cp "$MOCK_RELEASE/$name" "$out"
EOF
cat > "$TMP/bin/apk" <<'EOF'
#!/bin/sh
printf 'apk %s\n' "$*" >> "$MOCK_LOG"
EOF
cat > "$TMP/bin/opkg" <<'EOF'
#!/bin/sh
printf 'opkg %s\n' "$*" >> "$MOCK_LOG"
EOF
cat > "$TMP/bin/uci" <<'EOF'
#!/bin/sh
printf '%s\n' "$MOCK_CONFDIR"
EOF
chmod 0755 "$TMP/bin/"*

printf 'luci-integrity-payload\n' > "$TMP/release/luci-app-lucky_1.0.0-r10_all.apk"
printf 'core-integrity-payload\n' > "$TMP/release/lucky_3.8.1-r1_x86_64.apk"
(cd "$TMP/release" && "$REAL_SHA256SUM" *.apk > sha256sums.txt)

export MOCK_RELEASE="$TMP/release"
export MOCK_LOG="$TMP/install.log"
export MOCK_CONFDIR="$TMP/confdir"
export PATH="$TMP/bin:$PATH"
: > "$MOCK_LOG"

OUT=$(VERSION=1.0.0-r10 sh "$SCRIPT" 2>&1) || { printf '%s\n' "$OUT"; echo 'FAIL normal upgrade path'; exit 1; }
grep -q 'luci-app-lucky_1.0.0-r10_all.apk' "$MOCK_LOG" || { echo 'FAIL LuCI package not installed'; exit 1; }
if grep -q 'lucky_3\.8\.1-r1_x86_64\.apk' "$MOCK_LOG"; then
	echo 'FAIL core package was installed by the updater'; exit 1
fi
echo 'ok   upgrade installs only the LuCI package, never the core'

printf 'tampered-payload\n' > "$TMP/release/luci-app-lucky_1.0.0-r10_all.apk"
: > "$MOCK_LOG"
if VERSION=1.0.0-r10 sh "$SCRIPT" >/dev/null 2>&1; then
	echo 'FAIL tampered package was accepted'; exit 1
fi
[ ! -s "$MOCK_LOG" ] || { echo 'FAIL install was attempted after checksum failure'; exit 1; }
echo 'ok   sha256 mismatch aborts before installation'

# T3: a path-traversal VERSION must be rejected before any download.
if VERSION='1.0.0-r10/../../evil' sh "$SCRIPT" >/dev/null 2>&1; then
	echo 'FAIL path-traversal VERSION was accepted'; exit 1
fi
echo 'ok   path-traversal VERSION is rejected'

# T4: an unsafe UCI configdir must be refused before backup/install.
sed "s|/etc/config/lucky|$TMP/config-lucky|g" "$SCRIPT" > "$TMP/upgrade-local"
: > "$TMP/config-lucky"
if MOCK_CONFDIR=/etc VERSION=1.0.0-r10 sh "$TMP/upgrade-local" >/dev/null 2>&1; then
	echo 'FAIL unsafe configdir was accepted'; exit 1
fi
echo 'ok   unsafe configdir is refused'

echo
echo 'all upgrade script tests passed'
