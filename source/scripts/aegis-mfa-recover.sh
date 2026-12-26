#!/bin/bash
# ============================================================================
# AEGIS MFA
# Copyright (C) 2026-27 Lazaros Chalkidis
# License: GPLv3
# =========================================================================

set -u

EMHTTP="/usr/local/emhttp"
FLASH="/boot/config/plugins/aegis.mfa"
AUTH="${EMHTTP}/auth-request.php"
LOGIN="${EMHTTP}/webGui/include/.login.php"
SESSIONS="/var/lib/php"
BEGIN="// AEGIS_MFA_HOOK_BEGIN"
END="// AEGIS_MFA_HOOK_END"

say() { printf '%s\n' "$*"; }

restore_one() {
    local f="$1" bak="$1.aegis-bak"

    if [[ ! -e "$f" ]]; then
        say "  $f: not present, skipping"
        return 0
    fi

    if [[ -f "$bak" ]]; then
        if cp -f "$bak" "$f"; then
            rm -f "$bak"
            say "  $f: restored from backup"
        else
            say "  $f: FAILED to restore from backup"
            return 1
        fi
    elif grep -Eq "AEGIS_MFA_(HOOK|HOLD)_BEGIN" "$f" 2>/dev/null; then
        local tmp="${f}.aegis-recover"
        if sed -e '\|AEGIS_MFA_HOOK_BEGIN|,\|AEGIS_MFA_HOOK_END|d' -e '\|AEGIS_MFA_HOLD_BEGIN|,\|AEGIS_MFA_HOLD_END|d' "$f" > "$tmp" 2>/dev/null && [[ -s "$tmp" ]]; then
            if cat "$tmp" > "$f"; then
                rm -f "$tmp"
                say "  $f: hook stripped in place"
            else
                rm -f "$tmp"
                say "  $f: FAILED to write stripped file"
                return 1
            fi
        else
            rm -f "$tmp"
            say "  $f: FAILED to strip hook"
            return 1
        fi
    else
        say "  $f: already clean"
        return 0
    fi

    if grep -Eq "AEGIS_MFA_(HOOK|HOLD)_BEGIN" "$f" 2>/dev/null; then
        say "  $f: WARNING, a marker still remains, check the file by hand"
        return 1
    fi
    return 0
}

say "Aegis MFA recovery"
say "------------------"

rc=0
restore_one "$AUTH"  || rc=1
restore_one "$LOGIN" || rc=1

released=0
for s in "$SESSIONS"/sess_*; do
    [[ -f "$s" && ! -L "$s" ]] || continue
    grep -q "amfa_onhold" "$s" 2>/dev/null || continue
    grep -q "unraid_user" "$s" 2>/dev/null && continue
    if sed -i 's/amfa_onhold/unraid_user/g' "$s" 2>/dev/null; then
        released=$((released + 1))
    fi
done
if [[ $released -gt 0 ]]; then
    say "  $released session(s) waiting for a code were let through"
fi

if mkdir -p "$FLASH" 2>/dev/null && : > "$FLASH/DISABLE.flag" 2>/dev/null; then
    say "  DISABLE.flag set, MFA will stay off after reboot"
else
    say "  WARNING, could not write DISABLE.flag at $FLASH"
    rc=1
fi

say "------------------"
if [[ $rc -eq 0 ]]; then
    say "Done. The Unraid login files are stock and MFA is disabled."
    say "Log in with your password. Re-enable from Settings > Aegis MFA Settings when ready."
else
    say "Finished with warnings. If the login is still broken, the two files are:"
    say "  $AUTH"
    say "  $LOGIN"
    say "Remove any block between $BEGIN and $END by hand, and any between"
    say "// AEGIS_MFA_HOLD_BEGIN and // AEGIS_MFA_HOLD_END, then reboot."
fi
exit $rc
