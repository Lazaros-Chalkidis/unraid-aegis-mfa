#!/bin/bash
# ============================================================================
# AEGIS MFA
# Copyright (C) 2026-27 Lazaros Chalkidis
# License: GPLv3
# =========================================================================

set -u
pass=0; fail=0
t() { if [ "$2" = "0" ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL  $1"; fi; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/source"
FX="$ROOT/tests/fixtures"
SCRIPT="$SRC/scripts/aegis-mfa-recover.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
EMH="$WORK/emhttp"
FLASH="$WORK/flash"
SESS="$WORK/sessions"
mkdir -p "$EMH/webGui/include" "$FLASH" "$SESS"

SB="$WORK/recover.sh"
sed -e "s#^EMHTTP=.*#EMHTTP=\"$EMH\"#" \
    -e "s#^FLASH=.*#FLASH=\"$FLASH\"#" \
    -e "s#^SESSIONS=.*#SESSIONS=\"$SESS\"#" \
    "$SCRIPT" > "$SB"
chmod +x "$SB"

patch_fixtures() {
    cp "$FX/auth-request.vanilla.php" "$EMH/auth-request.php"
    cp "$FX/login.vanilla.php" "$EMH/webGui/include/.login.php"
    php -r '
      define("AEGIS_MFA_EMHTTP", $argv[1]);
      define("AEGIS_MFA_FLASH_DIR", $argv[2]);
      define("AEGIS_MFA_STATE_DIR", $argv[2]."/state");
      require $argv[3]."/include/AegisMfaInstall.php";
      $ok = true;
      foreach (aegis_mfa_patch_specs() as $s) { if (!aegis_mfa_patch_file($s)) $ok = false; }
      exit($ok ? 0 : 1);
    ' "$EMH" "$FLASH" "$SRC"
}

A_VAN=$(md5sum "$FX/auth-request.vanilla.php" | cut -d' ' -f1)
L_VAN=$(md5sum "$FX/login.vanilla.php" | cut -d' ' -f1)

patch_fixtures
t "path1 patched auth"  "$(grep -qc AEGIS_MFA_HOOK_BEGIN "$EMH/auth-request.php" >/dev/null; grep -q AEGIS_MFA_HOOK_BEGIN "$EMH/auth-request.php" && echo 0 || echo 1)"
t "path1 patched login twice" "$(grep -q AEGIS_MFA_HOOK_BEGIN "$EMH/webGui/include/.login.php" && grep -q AEGIS_MFA_HOLD_BEGIN "$EMH/webGui/include/.login.php" && echo 0 || echo 1)"
bash "$SB" >/dev/null 2>&1
t "path1 auth restored byte-identical"  "$([ "$(md5sum "$EMH/auth-request.php" | cut -d' ' -f1)" = "$A_VAN" ] && echo 0 || echo 1)"
t "path1 login restored byte-identical" "$([ "$(md5sum "$EMH/webGui/include/.login.php" | cut -d' ' -f1)" = "$L_VAN" ] && echo 0 || echo 1)"
t "path1 flag set"      "$([ -f "$FLASH/DISABLE.flag" ] && echo 0 || echo 1)"
t "path1 backups gone"  "$([ ! -f "$EMH/auth-request.php.aegis-bak" ] && echo 0 || echo 1)"

rm -f "$FLASH/DISABLE.flag"
patch_fixtures
find "$EMH" -name '*.aegis-bak' -delete
bash "$SB" >/dev/null 2>&1
t "path2 auth marker-free"  "$(grep -q AEGIS_MFA_HOOK "$EMH/auth-request.php" && echo 1 || echo 0)"
t "path2 login marker-free" "$(grep -q AEGIS_MFA_HOOK "$EMH/webGui/include/.login.php" && echo 1 || echo 0)"
t "path2 auth valid php"    "$(php -l "$EMH/auth-request.php" >/dev/null 2>&1 && echo 0 || echo 1)"
t "path2 login valid php"   "$(php -l "$EMH/webGui/include/.login.php" >/dev/null 2>&1 && echo 0 || echo 1)"
t "path2 auth byte-identical to vanilla"  "$([ "$(md5sum "$EMH/auth-request.php" | cut -d' ' -f1)" = "$A_VAN" ] && echo 0 || echo 1)"
t "path2 login hold-marker-free" "$(grep -q AEGIS_MFA_HOLD "$EMH/webGui/include/.login.php" && echo 1 || echo 0)"
t "path2 login byte-identical to vanilla" "$([ "$(md5sum "$EMH/webGui/include/.login.php" | cut -d' ' -f1)" = "$L_VAN" ] && echo 0 || echo 1)"

rm -f "$FLASH/DISABLE.flag"
bash "$SB" >/dev/null 2>&1
t "path3 idempotent auth valid" "$(php -l "$EMH/auth-request.php" >/dev/null 2>&1 && echo 0 || echo 1)"
t "path3 flag set again"        "$([ -f "$FLASH/DISABLE.flag" ] && echo 0 || echo 1)"

rm -f "$FLASH/DISABLE.flag"
rm -f "$EMH/webGui/include/.login.php"
bash "$SB" >/dev/null 2>&1
rc=$?
t "path4 missing file non-fatal" "$([ "$rc" -eq 0 ] && echo 0 || echo 1)"

rm -f "$FLASH/DISABLE.flag"
HELD='unraid_login|i:1;amfa_onhold|s:4:"root";note|s:16:"amfa_onhold here";'
FREE='unraid_login|i:1;unraid_user|s:4:"root";'
BOTH='unraid_login|i:1;amfa_onhold|s:4:"root";unraid_user|s:4:"root";'
printf '%s' "$HELD" > "$SESS/sess_held"
printf '%s' "$FREE" > "$SESS/sess_free"
printf '%s' "$BOTH" > "$SESS/sess_both"
printf '%s' "$HELD" > "$WORK/outside"
printf '%s' "$HELD" > "$SESS/notes"
ln -s "$WORK/outside" "$SESS/sess_link"
chmod 600 "$SESS/sess_held"
out="$(bash "$SB" 2>&1)"
t "path5 held session released" "$([ "$(cat "$SESS/sess_held")" = 'unraid_login|i:1;unraid_user|s:4:"root";note|s:16:"unraid_user here";' ] && echo 0 || echo 1)"
t "path5 released file keeps its mode" "$([ "$(stat -c %a "$SESS/sess_held")" = "600" ] && echo 0 || echo 1)"
t "path5 free session untouched" "$([ "$(cat "$SESS/sess_free")" = "$FREE" ] && echo 0 || echo 1)"
t "path5 session with its user untouched" "$([ "$(cat "$SESS/sess_both")" = "$BOTH" ] && echo 0 || echo 1)"
t "path5 link target untouched" "$([ "$(cat "$WORK/outside")" = "$HELD" ] && [ -L "$SESS/sess_link" ] && echo 0 || echo 1)"
t "path5 other files untouched" "$([ "$(cat "$SESS/notes")" = "$HELD" ] && echo 0 || echo 1)"
t "path5 release reported" "$(printf '%s' "$out" | grep -q "1 session(s) waiting for a code" && echo 0 || echo 1)"
out="$(bash "$SB" 2>&1)"
t "path5 second run releases nothing" "$(printf '%s' "$out" | grep -q "waiting for a code" && echo 1 || echo 0)"

echo "recover.test.sh: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
