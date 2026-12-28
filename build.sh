#!/bin/bash
# ============================================================================
# AEGIS MFA
# Copyright (C) 2026-27 Lazaros Chalkidis
# License: GPLv3
# =========================================================================

PLUGIN_NAME="aegis.mfa"
AUTHOR="Lazaros Chalkidis"
GITHUB_USER="Lazaros-Chalkidis"
GIT_URL="https://github.com/Lazaros-Chalkidis/unraid-aegis-mfa"
RAW_URL="${GIT_URL/github.com/raw.githubusercontent.com}"
PACKAGE_DIR_FINAL="packages"
PACKAGE_DIR_TEMP="package-temp"
MIN_UNRAID="7.3.1"

BASE_VERSION=$(date +'%Y.%m.%d')
LETTER_SUFFIX="${1}"
STAGE_INPUT="${2}"
LOCAL_INSTALL="${3:-}"

if [[ "$STAGE_INPUT" == "local" ]]; then
    LOCAL_INSTALL="local"
    STAGE_INPUT=""
fi

case "$LETTER_SUFFIX" in
    ""|[a-z]) ;;
    *) echo "Suffix must be empty or one lowercase letter (a-z). Refusing to build."; exit 1 ;;
esac
case "$STAGE_INPUT" in
    ""|dev|release) ;;
    *) echo "Stage must be empty, 'dev' or 'release'. Refusing to build."; exit 1 ;;
esac
case "$LOCAL_INSTALL" in
    ""|local) ;;
    *) echo "Third argument must be empty or 'local'. Refusing to build."; exit 1 ;;
esac

STAGE_SUFFIX=""
if [[ -n "$STAGE_INPUT" && "$STAGE_INPUT" != "release" ]]; then
    STAGE_SUFFIX="-${STAGE_INPUT}"
fi
VERSION="${BASE_VERSION}${LETTER_SUFFIX}${STAGE_SUFFIX}"

if [[ "$LOCAL_INSTALL" == "local" ]]; then
    BRANCH="local"
    PLUGIN_URL_STRUCTURE=""
    CHANGES_TEXT="- Local build (embedded package; no URL download)."
elif [[ "$STAGE_INPUT" == "dev" ]]; then
    BRANCH="dev"
    PLUGIN_URL_STRUCTURE="&gitURL;/raw/&branch;/packages/&name;-&version;.txz"
    CHANGES_TEXT="- Development build from the 'dev' branch. For testing only."
else
    BRANCH="main"
    PLUGIN_URL_STRUCTURE="&gitURL;/releases/download/&version;/&name;-&version;.txz"
    CHANGES_TEXT="- Automated release build."
fi

CHANGELOG_MD_FILE="CHANGELOG.md"
if [[ -f "$CHANGELOG_MD_FILE" ]]; then
    CHANGELOG_TITLE="$(awk '/^# /{sub(/^# +/, ""); sub(/[ \t\r]+$/, ""); print; exit}' "$CHANGELOG_MD_FILE")"
    if [[ "$CHANGELOG_TITLE" != "Aegis MFA" ]]; then
        echo "The title of CHANGELOG.md is ${CHANGELOG_TITLE:-missing}, this plugin is Aegis MFA."
        echo "Put the CHANGELOG.md of Aegis MFA back. Refusing to build."
        exit 1
    fi
    if grep -qF ']]>' "$CHANGELOG_MD_FILE"; then
        echo "CHANGELOG.md contains ']]>' which would break out of the CDATA block."
        echo "Remove it. Refusing to build."
        exit 1
    fi
    CHANGELOG_TOP="$(grep -m1 -oE '^## Version [0-9]{4}\.[0-9]{2}\.[0-9]{2}[a-z]?' "$CHANGELOG_MD_FILE" | awk '{print $3}')"
    if [[ "$BRANCH" == "main" && "$CHANGELOG_TOP" != "${BASE_VERSION}${LETTER_SUFFIX}" ]]; then
        echo "CHANGELOG.md starts with version ${CHANGELOG_TOP:-none}, this build is ${BASE_VERSION}${LETTER_SUFFIX}."
        echo "Change the top heading of CHANGELOG.md. Refusing to build."
        exit 1
    fi
    CHANGES_BLOCK="$(cat "$CHANGELOG_MD_FILE")"
else
    CHANGES_BLOCK="### ${VERSION}
${CHANGES_TEXT}"
fi

echo "=============================================="
echo " Aegis MFA build"
echo " Version : ${VERSION}"
echo " Branch  : ${BRANCH}"
echo "=============================================="

TESTS="passed"
if [[ "${SKIP_TESTS}" == "1" ]]; then
    echo "SKIP_TESTS=1 - test suite skipped by request."
    TESTS="SKIPPED by request"
elif ! command -v php &>/dev/null; then
    echo "----------------------------------------------------"
    echo " php not found on this machine: tests were SKIPPED."
    echo " The package is built, but nothing has verified it."
    echo " Run ./tests/run-all.sh where PHP is available"
    echo " (the Unraid box will do) before you publish."
    echo "----------------------------------------------------"
    TESTS="SKIPPED, no php here"
elif [[ -f tests/run-all.sh ]]; then
    echo "Running test suite..."
    if ! bash tests/run-all.sh > /tmp/aegis-mfa-tests.log 2>&1; then
        echo "TESTS FAILED - build aborted. See /tmp/aegis-mfa-tests.log"
        tail -20 /tmp/aegis-mfa-tests.log
        exit 1
    fi
    echo "Tests passed: $(grep -c 'passed, 0 failed' /tmp/aegis-mfa-tests.log) suites"
else
    TESTS="SKIPPED, tests/run-all.sh is missing"
fi

fail() {
    echo "$1"
    echo "Build aborted, the previous package and .plg were not touched."
    exit 1
}
trap 'rm -rf "${PACKAGE_DIR_TEMP}"' EXIT

rm -rf "${PACKAGE_DIR_TEMP}"
PLUGIN_DEST="${PACKAGE_DIR_TEMP}/usr/local/emhttp/plugins/${PLUGIN_NAME}"
mkdir -p "${PLUGIN_DEST}"
cp -R source/* "${PLUGIN_DEST}/" && diff -r -x .DS_Store source "${PLUGIN_DEST}" || fail "source/ was not copied whole."

echo "${VERSION}" > "${PLUGIN_DEST}/VERSION"

cat > "${PLUGIN_DEST}/branch.meta" << METAEOF
BRANCH="${BRANCH}"
IS_MAIN_BRANCH=$([[ "$BRANCH" == "main" ]] && echo "1" || echo "0")
METAEOF

find "${PLUGIN_DEST}" -type f ! -name "*.png" -exec sed -i 's/\r$//' {} \;

find "${PLUGIN_DEST}" -type d      -exec chmod 755 {} \;
find "${PLUGIN_DEST}" -type f      -exec chmod 644 {} \;
find "${PLUGIN_DEST}" -name "*.sh" -exec chmod 755 {} \;
chmod 755 "${PLUGIN_DEST}/event/started"
chmod 755 "${PLUGIN_DEST}/scripts/aegis-mfa"
chmod 755 "${PLUGIN_DEST}/scripts/aegis-mfa-cron"

FILENAME="${PLUGIN_NAME}-${VERSION}"
PACKAGE_PATH="${PACKAGE_DIR_FINAL}/${FILENAME}.txz"
PACKAGE_NEW="${PACKAGE_DIR_TEMP}/${FILENAME}.txz"
PLG_NEW="${PACKAGE_DIR_TEMP}/${PLUGIN_NAME}.plg"

echo "Creating package: ${FILENAME}.txz ..."
find "${PACKAGE_DIR_TEMP}/usr" -type d -exec chmod 755 {} \;
if tar --version 2>/dev/null | grep -q "GNU tar"; then
    TAR_OWNER=(--owner=0 --group=0 --numeric-owner)
else
    TAR_OWNER=(--uid 0 --gid 0 --numeric-owner)
fi
tar "${TAR_OWNER[@]}" -C "${PACKAGE_DIR_TEMP}" -cJf "${PACKAGE_NEW}" usr || fail "tar did not finish."
mkdir "${PACKAGE_DIR_TEMP}/check"
tar -C "${PACKAGE_DIR_TEMP}/check" -xJf "${PACKAGE_NEW}" && diff -r "${PACKAGE_DIR_TEMP}/usr" "${PACKAGE_DIR_TEMP}/check/usr" \
    || fail "The package does not unpack to what went into it."
echo "Package: $(du -h "${PACKAGE_NEW}" | cut -f1), unpacked and compared"

if command -v md5sum &>/dev/null; then
    PACKAGE_MD5="$(md5sum "${PACKAGE_NEW}" | cut -d' ' -f1)"
elif command -v md5 &>/dev/null; then
    PACKAGE_MD5="$(md5 -q "${PACKAGE_NEW}")"
else
    echo "md5sum/md5 not found - MD5 will be empty in PLG!"
    PACKAGE_MD5=""
fi
echo "MD5: ${PACKAGE_MD5}"

b64_nolf() {
    if base64 --help 2>/dev/null | grep -q -- "-w"; then
        base64 -w 0 "$1"
    else
        base64 "$1" | tr -d '\n'
    fi
}

PLG_DESCRIPTION="Two-factor authentication for the Unraid webGUI. TOTP codes from any authenticator app or a passkey, per user, with backup codes, trusted LAN bypass, and lockout protection. Fail-open by design: a fault can never lock you out."

PLG_VERSION_GATE='UNRAID_VER=$(sed -n "s/^version=\"\(.*\)\"/\1/p" /etc/unraid-version 2>/dev/null)
MIN_VER="'"${MIN_UNRAID}"'"
if [ -z "$UNRAID_VER" ]; then
    echo "Cannot read /etc/unraid-version. Installation aborted."
    exit 1
fi
LOWEST=$(printf "%s\n%s\n" "$UNRAID_VER" "$MIN_VER" | sort -V | head -1)
TOO_OLD=0
if [ "$UNRAID_VER" != "$MIN_VER" ]; then
    if [ "$LOWEST" != "$MIN_VER" ]; then
        TOO_OLD=1
    fi
fi
if [ "$TOO_OLD" = "1" ]; then
    echo ""
    echo "----------------------------------------------------"
    echo " Aegis MFA requires Unraid ${MIN_VER} or newer."
    echo " This server runs ${UNRAID_VER}."
    echo ""
    echo " Older releases ship different PHP and nginx internals,"
    echo " and this plugin patches the login path. Installing on"
    echo " an unverified base is not safe, so it is refused."
    echo ""
    echo " Installation aborted. Nothing was changed."
    echo "----------------------------------------------------"
    echo ""
    exit 1
fi'

PLG_OLD_PACKAGES='[ -f /var/lib/pkgtools/packages/&name;-&version; ] || exit 0
STAMP=$(date +%Y-%m-%d,%T)
for pkg in /var/lib/pkgtools/packages/&name;-[0-9]*; do
  if [ ! -f "$pkg" ] || [ "${pkg##*/}" = "&name;-&version;" ]; then continue; fi
  mv "$pkg" "$pkg-upgraded-$STAMP" || continue
  removepkg "${pkg##*/}-upgraded-$STAMP" | grep -v "Skipping\.\|Removing files:"
done
for txz in /boot/config/plugins/&name;/&name;-[0-9]*.txz; do
  if [ ! -f "$txz" ] || [ "${txz##*/}" = "&name;-&version;.txz" ]; then continue; fi
  if rm -f "$txz"; then echo "Removed old package ${txz##*/}"; else echo "Could not remove old package ${txz##*/}"; fi
done'

PLG_INSTALL_SCRIPT='chown root:root /usr /usr/local /usr/local/emhttp /usr/local/emhttp/plugins
chown -R root:root /usr/local/emhttp/plugins/&name;
find /usr/local/emhttp/plugins/&name; -type d -exec chmod 755 {} \;
find /usr/local/emhttp/plugins/&name; -type f -exec chmod 644 {} \;
find /usr/local/emhttp/plugins/&name; -name "*.sh" -exec chmod 755 {} \;

chmod 755 /usr/local/emhttp/plugins/&name;/event/started
chmod 755 /usr/local/emhttp/plugins/&name;/scripts/aegis-mfa
chmod 755 /usr/local/emhttp/plugins/&name;/scripts/aegis-mfa-cron

ln -sf /usr/local/emhttp/plugins/&name;/scripts/aegis-mfa /usr/local/sbin/aegis-mfa

install -m 0644 /usr/local/emhttp/plugins/&name;/&name;.cron /etc/cron.d/aegis-mfa
/etc/rc.d/rc.crond restart >/dev/null 2>/dev/null

mkdir -p /boot/config/plugins/&name;
if [ ! -f /boot/config/plugins/&name;/config.json ]; then
    cp /usr/local/emhttp/plugins/&name;/config.default.json /boot/config/plugins/&name;/config.json
fi

if [ -f /boot/config/plugins/&name;/compat.json ]; then
    rm -f /boot/config/plugins/&name;/compat.json
    logger -t aegis-mfa "removed obsolete compat.json from the boot device"
    echo " Removed obsolete compat.json (tested-release list, no longer used)."
fi

if ! diff -q /usr/local/emhttp/plugins/&name;/scripts/aegis-mfa-recover.sh /boot/config/plugins/&name;/recover.sh >/dev/null 2>/dev/null; then
    cp -f /usr/local/emhttp/plugins/&name;/scripts/aegis-mfa-recover.sh /boot/config/plugins/&name;/recover.sh 2>/dev/null
    chmod 0755 /boot/config/plugins/&name;/recover.sh 2>/dev/null
fi

php -r "require \"/usr/local/emhttp/plugins/&name;/include/AegisMfaInstall.php\"; \$r = aegis_mfa_reconcile_patches(); echo \"patch state: \" . (\$r[\"state\"] ?? \"unknown\") . PHP_EOL;" 2>/dev/null

echo ""
echo "----------------------------------------------------"
echo " &name; (&branch; build) installed successfully."
echo " Version : &version;"
echo " Settings: Settings > Aegis MFA Settings"
echo ""
echo " MFA is OFF until you enable it. Enabling starts a"
echo " 24h dry-run so you can confirm it works before it"
echo " is enforced."
echo ""
echo " Locked out? From SSH or the console:  aegis-mfa disable"
echo "----------------------------------------------------"
echo ""'

PLG_REMOVE_SCRIPT='SWITCH_OFF=0
if [[ -f /usr/local/emhttp/plugins/&name;/include/AegisMfaInstall.php ]]; then
    if php -r "require \"/usr/local/emhttp/plugins/&name;/include/AegisMfaInstall.php\"; require \"/usr/local/emhttp/plugins/&name;/include/AegisMfaAdmin.php\"; \$r = aegis_mfa_uninstall(); aegis_mfa_sessions_release(); echo \"login files restored: \" . (\$r[\"state\"] ?? \"unknown\") . PHP_EOL; exit(aegis_mfa_set_enabled(false) ? 0 : 1);" 2>/dev/null; then
        SWITCH_OFF=1
    fi
fi

rm -f /usr/local/sbin/aegis-mfa
rm -f /etc/cron.d/aegis-mfa
/etc/rc.d/rc.crond restart >/dev/null 2>/dev/null

rm -rf /var/local/&name;

for pkg in /var/lib/pkgtools/packages/&name;-[0-9]*; do
  if [ -f "$pkg" ]; then removepkg "${pkg##*/}"; fi
done
rm -rf /usr/local/emhttp/plugins/&name;

rm -f /boot/config/plugins/&name;/recover.sh
rm -f /boot/config/plugins/&name;/&name;-*.txz
rm -f /boot/config/plugins/&name;/lockouts.json
rm -f /boot/config/plugins/&name;/config.json.tmp /boot/config/plugins/&name;/secrets.json.tmp /boot/config/plugins/&name;/lockouts.json.tmp

if [[ "$SWITCH_OFF" == "1" ]]; then
    rm -f /boot/config/plugins/&name;/DISABLE.flag
fi
rmdir /boot/config/plugins/&name; 2>/dev/null

echo ""
echo "----------------------------------------------------"
echo " &name; has been removed."
if grep -qs AEGIS_MFA_ /usr/local/emhttp/auth-request.php /usr/local/emhttp/webGui/include/.login.php; then
    echo " Some of its lines are still in the Unraid login files."
    echo " They do nothing without the plugin and the next reboot"
    echo " clears them. Password-only login is active again."
else
    echo " The Unraid login files were restored to stock and"
    echo " password-only login is active again."
fi
echo ""
echo " Your settings and 2FA enrolments were left in place:"
echo "   /boot/config/plugins/&name;/"
echo " A reinstall picks them up, with MFA switched off until"
echo " you turn it back on. To erase them instead, including"
echo " the TOTP secrets and the backup codes:"
echo "   rm -rf /boot/config/plugins/&name;"
echo "----------------------------------------------------"
echo ""'

echo "Generating ${PLUGIN_NAME}.plg (${BRANCH} target)..."

if [[ "$LOCAL_INSTALL" == "local" ]]; then
    PACKAGE_B64="$(b64_nolf "${PACKAGE_NEW}")"

    cat > "${PLG_NEW}" << EOF || fail "The .plg was not written."
<?xml version='1.0' standalone='yes'?>
<!DOCTYPE PLUGIN [
 <!ENTITY name    "${PLUGIN_NAME}">
 <!ENTITY author  "${AUTHOR}">
 <!ENTITY version "${VERSION}">
 <!ENTITY branch  "${BRANCH}">
 <!ENTITY gitURL  "${GIT_URL}">
 <!ENTITY selfURL "${RAW_URL}/&branch;/&name;.plg">
 <!ENTITY launch  "Settings/AegisMfa">
]>

<PLUGIN name="&name;" Title="Aegis MFA" author="&author;" version="&version;"
        pluginURL="&selfURL;" launch="&launch;"
        icon="icon-aegismfa"
        min="${MIN_UNRAID}"
        support="${GIT_URL}/issues">

<DESCRIPTION>
<![CDATA[
${PLG_DESCRIPTION}
]]>
</DESCRIPTION>

<CHANGES>
<![CDATA[
${CHANGES_BLOCK}
]]>
</CHANGES>

<FILE Run="/bin/bash">
<INLINE>
${PLG_VERSION_GATE}
</INLINE>
</FILE>

<FILE Name="/boot/config/plugins/&name;/&name;-&version;.txz.b64">
  <INLINE>${PACKAGE_B64}</INLINE>
</FILE>

<FILE Run="/bin/bash">
<INLINE>
mkdir -p /boot/config/plugins/&name;
base64 -d /boot/config/plugins/&name;/&name;-&version;.txz.b64 \\
    > /boot/config/plugins/&name;/&name;-&version;.txz 2>/dev/null || \\
  base64 -D /boot/config/plugins/&name;/&name;-&version;.txz.b64 \\
    > /boot/config/plugins/&name;/&name;-&version;.txz
rm -f /boot/config/plugins/&name;/&name;-&version;.txz.b64
upgradepkg --install-new /boot/config/plugins/&name;/&name;-&version;.txz
</INLINE>
</FILE>

<FILE Run="/bin/bash">
<INLINE>
${PLG_OLD_PACKAGES}
</INLINE>
</FILE>

<FILE Run="/bin/bash">
<INLINE>
${PLG_INSTALL_SCRIPT}
</INLINE>
</FILE>

<FILE Run="/bin/bash" Method="remove">
<INLINE>
${PLG_REMOVE_SCRIPT}
</INLINE>
</FILE>

</PLUGIN>
EOF

else

    cat > "${PLG_NEW}" << EOF || fail "The .plg was not written."
<?xml version='1.0' standalone='yes'?>
<!DOCTYPE PLUGIN [
 <!ENTITY name      "${PLUGIN_NAME}">
 <!ENTITY author    "${AUTHOR}">
 <!ENTITY version   "${VERSION}">
 <!ENTITY branch    "${BRANCH}">
 <!ENTITY gitURL    "${GIT_URL}">
 <!ENTITY pluginURL "${PLUGIN_URL_STRUCTURE}">
 <!ENTITY selfURL   "${RAW_URL}/&branch;/&name;.plg">
 <!ENTITY md5       "${PACKAGE_MD5}">
 <!ENTITY launch    "Settings/AegisMfa">
]>

<PLUGIN name="&name;" Title="Aegis MFA" author="&author;" version="&version;"
        pluginURL="&selfURL;" launch="&launch;"
        icon="icon-aegismfa"
        min="${MIN_UNRAID}"
        support="${GIT_URL}/issues">

<DESCRIPTION>
<![CDATA[
${PLG_DESCRIPTION}
]]>
</DESCRIPTION>

<CHANGES>
<![CDATA[
${CHANGES_BLOCK}
]]>
</CHANGES>

<FILE Run="/bin/bash">
<INLINE>
${PLG_VERSION_GATE}
</INLINE>
</FILE>

<FILE Name="/boot/config/plugins/&name;/&name;-&version;.txz" Run="upgradepkg --install-new">
  <URL>&pluginURL;</URL>
  <MD5>&md5;</MD5>
</FILE>

<FILE Run="/bin/bash">
<INLINE>
${PLG_OLD_PACKAGES}
</INLINE>
</FILE>

<FILE Run="/bin/bash">
<INLINE>
${PLG_INSTALL_SCRIPT}
</INLINE>
</FILE>

<FILE Run="/bin/bash" Method="remove">
<INLINE>
${PLG_REMOVE_SCRIPT}
</INLINE>
</FILE>

</PLUGIN>
EOF

fi

if [[ "$LOCAL_INSTALL" == "local" ]]; then EXPECTED_RUNNERS=5; else EXPECTED_RUNNERS=4; fi
if command -v php &>/dev/null && php -r 'exit(class_exists("DOMDocument") ? 0 : 1);'; then
    php -r '
        $f = $argv[1];
        libxml_use_internal_errors(true);
        $d = new DOMDocument();
        if (!$d->load($f)) {
            $e = libxml_get_errors();
            fwrite(STDERR, "PLG is not valid XML: " . trim($e[0]->message ?? "unknown") . PHP_EOL);
            exit(1);
        }
        $runners = 0;
        foreach ($d->getElementsByTagName("FILE") as $n) {
            if ($n->hasAttribute("Run") && $n->getElementsByTagName("INLINE")->length) $runners++;
        }
        if ($runners !== (int)$argv[2]) {
            fwrite(STDERR, "PLG has $runners inline script blocks, expected {$argv[2]}. Refusing." . PHP_EOL);
            exit(1);
        }
    ' "${PLG_NEW}" "${EXPECTED_RUNNERS}" || fail "The .plg did not pass its check."
else
    echo "Note: no DOMDocument here, the .plg was not parsed. Build again where PHP has ext-xml."
fi

mkdir -p "${PACKAGE_DIR_FINAL}" && mv "${PACKAGE_NEW}" "${PACKAGE_PATH}" && mv "${PLG_NEW}" "${PLUGIN_NAME}.plg" \
    || fail "The new package could not be moved into ${PACKAGE_DIR_FINAL}/."
find "${PACKAGE_DIR_FINAL}" -type f ! -name "${FILENAME}.txz" -delete

echo ""
echo "Build complete!"
echo "   Package : ${PACKAGE_PATH}  ($(du -h "${PACKAGE_PATH}" | cut -f1))"
echo "   PLG     : ${PLUGIN_NAME}.plg"
echo "   MD5     : ${PACKAGE_MD5}"
echo "   Version : ${VERSION}"
echo "   Branch  : ${BRANCH}"
echo "   Min     : Unraid ${MIN_UNRAID}"
echo "   Tests   : ${TESTS}"
echo ""
