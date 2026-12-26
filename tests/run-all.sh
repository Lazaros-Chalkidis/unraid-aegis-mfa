#!/bin/bash
# ============================================================================
# AEGIS MFA
# Copyright (C) 2026-27 Lazaros Chalkidis
# License: GPLv3
# =========================================================================

cd "$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")/.." || exit 2

if ! command -v php >/dev/null 2>&1; then
    echo "php not found: skipping the PHP test suites."
    echo "Install PHP CLI to run them, or run them on the Unraid box."
    exit 0
fi

fail=0
for suite in tests/*.test.php; do
    [ -f "$suite" ] || continue
    echo "### $suite"
    php "$suite" || fail=1
    echo
done

if python3 -c "import numpy" >/dev/null 2>&1; then
    echo "### tests/qr_decode.py"
    python3 tests/qr_decode.py
    case "$?" in 0|2) ;; *) fail=1 ;; esac
    echo
else
    echo "### tests/qr_decode.py - skipped (needs python3 with numpy)"
    echo
fi
php -r '@unlink(sys_get_temp_dir() . "/aegis_qr_dump.json");'

echo "### tests/recover.test.sh"
bash tests/recover.test.sh
[ "$?" -eq 0 ] || fail=1
echo

if [ "$fail" -eq 0 ]; then
    echo "ALL SUITES PASSED"
else
    echo "SOME SUITES FAILED"
fi
exit $fail
