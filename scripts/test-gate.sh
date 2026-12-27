#!/bin/sh
# Behaviour tests for lucky-gate using a stub core binary.
# Never touches /usr/bin/lucky or system credential files.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SRC="$ROOT/root/usr/libexec/lucky-gate"
TMP=$(mktemp -d /tmp/lucky-gate-test.XXXXXX)
trap 'rm -rf "$TMP"' EXIT INT TERM

mkdir -p "$TMP/bin" "$TMP/conf" "$TMP/conf2" "$TMP/lock" "$TMP/outside"
sed \
	-e "s|^PROG=/usr/bin/lucky|PROG=$TMP/bin/luckystub|" \
	-e "s|^CURRENT_CRED_FILE=/etc/lucky-current-credentials|CURRENT_CRED_FILE=$TMP/current|" \
	-e "s|^CURRENT_CRED_META=/etc/lucky-current-credentials.meta|CURRENT_CRED_META=$TMP/current.meta|" \
	-e "s|^INITIAL_CRED_FILE=/etc/lucky-initial-credentials|INITIAL_CRED_FILE=$TMP/initial|" \
	-e "s|^LOCK_DIR=/var/lock/lucky-gate.lock|LOCK_DIR=$TMP/lock/gate.lock|" \
	-e 's|\[ "\$i" -lt 30 \]|[ "$i" -lt 2 ]|' \
	"$SRC" > "$TMP/gate"
chmod 0755 "$TMP/gate"

cat > "$TMP/bin/luckystub" <<'EOF'
#!/bin/sh
printf 'ARGV:' >> "$ARGV_LOG"
for a in "$@"; do printf ' [%s]' "$a" >> "$ARGV_LOG"; done
printf '\n' >> "$ARGV_LOG"
if [ "$1" = "-baseConfInfo" ]; then
	printf '{"BaseConfigure":{"AdminWebListenPort":16601,"AllowInternetaccess":false}}\n'
	exit 0
fi
if [ "$1" = "-setconf" ]; then
	dir='' key=''
	while [ "$#" -gt 0 ]; do
		case "$1" in
			-cd) dir="$2"; shift 2 ;;
			-key) key="$2"; shift 2 ;;
			*) shift ;;
		esac
	done
	[ -n "$dir" ] || exit 1
	case "$key" in
		AdminAccount|AdminPassword)
			printf 'hashed:%s\n' "$key" >> "$dir/admin.toml" ;;
		*)
			printf '{"BaseConfigure":{}}\n' > "$dir/lucky_base.lkcf" ;;
	esac
fi
exit 0
EOF
chmod 0755 "$TMP/bin/luckystub"
export ARGV_LOG="$TMP/argv.log"
: > "$ARGV_LOG"

G="$TMP/gate"
D="$TMP/conf"
pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1" >&2; exit 1; }

# T1: reveal JSON must survive tabs, quotes and backslashes in the password.
printf 'hashed-admin\n' > "$D/admin.toml"
FP=$(sha256sum "$D/admin.toml" | cut -d' ' -f1)
printf 'configdir: %s\nfingerprint: %s\n' "$D" "$FP" > "$TMP/current.meta"
printf 'account: admTest1234\npassword: Str0ng\t"Ab\\7\n' > "$TMP/current"
OUT=$("$G" reveal "$D") || fail 'T1 reveal failed'
printf '%s\n' "$OUT" | node -e "
let s=''; process.stdin.on('data',d=>s+=d).on('end',()=>{
  const c=JSON.parse(s);
  if (c.account !== 'admTest1234' || c.password !== 'Str0ng\t\"Ab\\\\7')
    process.exit(1);
});" || fail 'T1 reveal JSON parse or value mismatch'
pass 'T1 reveal escapes control characters into valid JSON'

# T2: seed must not overwrite an existing credential when state is missing.
printf 'existing-credential\n' > "$TMP/conf2/admin.toml"
printf 'AdminAccount=strong\n' > "$TMP/conf2/.netforge-cred-state"
if "$G" seed "$TMP/conf2" >/dev/null 2>&1; then fail 'T2 seed overwrote an existing credential'; fi
[ "$(cat "$TMP/conf2/admin.toml")" = "existing-credential" ] || fail 'T2 credential changed'
pass 'T2 seed refuses to overwrite an existing credential without strong state'

# T3: check-cred blocks a missing credential file.
printf 'AdminAccount=strong\nAdminPassword=strong\n' > "$D/.netforge-cred-state"
"$G" check-cred "$D" || fail 'T3 check-cred rejected a strong credential'
rm -f "$D/admin.toml"
if "$G" check-cred "$D" >/dev/null 2>&1; then fail 'T3 check-cred accepted a missing credential'; fi
printf 'hashed-admin\n' > "$D/admin.toml"
pass 'T3 check-cred refuses to start without an administrator file'

# T4: reveal refuses a stale mirror after an out-of-band password change.
printf 'hashed-admin-rotated-out-of-band\n' > "$D/admin.toml"
if "$G" reveal "$D" >/dev/null 2>&1; then fail 'T4 reveal served a stale mirror'; fi
pass 'T4 reveal detects out-of-band credential changes'

# T5: an intermediate symlink in configdir is rejected.
ln -s "$TMP/conf" "$TMP/link"
if "$G" info "$TMP/link" >/dev/null 2>&1; then fail 'T5 info accepted a symlinked configdir'; fi
pass 'T5 configdir validates every path component'

# T6: a leading-dash admin account is rejected before reaching -setconf.
if "$G" set AdminAccount '-evil' "$D" >/dev/null 2>&1; then fail 'T6 accepted a leading-dash account'; fi
pass 'T6 leading-dash option-like values are rejected'

# T7: key whitelist and lock are enforced on set.
if "$G" set UnknownKey 'x' "$D" >/dev/null 2>&1; then fail 'T7 accepted an unknown key'; fi
mkdir "$TMP/lock/gate.lock"
if "$G" set AdminWebListenPort 16602 "$D" >/dev/null 2>&1; then fail 'T7 ignored the operation lock'; fi
[ -d "$TMP/lock/gate.lock" ] || fail 'T7 failed process removed a lock it did not own'
rm -rf "$TMP/lock/gate.lock"
"$G" set AdminWebListenPort 16602 "$D" || fail 'T7 lock was not released'
pass 'T7 key whitelist and atomic lock work'

# T8: files created by the gate must be root-only from creation (umask 077).
"$G" set AdminWebListenPort 16603 "$D" || fail 'T8 set failed'
mode=$(stat -c '%a' "$D/lucky_base.lkcf" 2>/dev/null || stat -f '%Lp' "$D/lucky_base.lkcf")
[ "$mode" = 600 ] || fail "T8 gate-created file mode was $mode, expected 600"
pass 'T8 gate-created files use umask 077'

# T9: a missing state marker must not brick an installation with real credentials.
rm -f "$D/.netforge-cred-state"
"$G" check-cred "$D" || fail 'T9 check-cred refused an existing credential without state'
printf 'AdminAccount=strong\nAdminPassword=strong\n' > "$D/.netforge-cred-state"
pass 'T9 missing state marker does not brick an existing installation'

# T10: an incomplete credential mirror must be refused.
rm -f "$TMP/current"
if "$G" set AdminPassword 'Str0ng!New9' "$D" >/dev/null 2>&1; then
	fail 'T10 accepted a credential update with an incomplete mirror'
fi
pass 'T10 incomplete credential mirror is refused'

printf '\nall gate behaviour tests passed\n'
