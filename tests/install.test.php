<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/strict.php';

if (($argv[1] ?? '') === 'files') {
    define('AEGIS_MFA_EMHTTP', $argv[2] . '/emhttp');
    define('AEGIS_MFA_FLASH_DIR', $argv[2] . '/flash');
    define('AEGIS_MFA_STATE_DIR', $argv[2] . '/state');
    define('AEGIS_MFA_NOTIFY_BIN', $argv[2] . '/notify');
    define('AEGIS_MFA_SESSION_DIR', $argv[2] . '/sessions');
    define('AEGIS_MFA_GATE_PATH', $argv[2] . '/plugin/include/AegisMfaGate.php');
    require $argv[2] . '/plugin/include/AegisMfaInstall.php';
    $r = aegis_mfa_reconcile_patches();
    aegis_mfa_notify_patch_state();
    echo json_encode([$r['ok'], $r['reason'], aegis_mfa_patch_state()['state']]);
    exit(0);
}

$work = work_dir('install');
$emhttp = $work . '/emhttp';
@mkdir($emhttp . '/webGui/include', 0700, true);
@mkdir($work . '/flash', 0700, true);

define('AEGIS_MFA_EMHTTP', $emhttp);
define('AEGIS_MFA_FLASH_DIR', $work . '/flash');
define('AEGIS_MFA_STATE_DIR', $work . '/state');
define('AEGIS_MFA_NOTIFY_BIN', $work . '/notify');
define('AEGIS_MFA_SESSION_DIR', $work . '/sessions');
@mkdir(AEGIS_MFA_SESSION_DIR, 0700, true);
ini_set('session.save_path', AEGIS_MFA_SESSION_DIR);
ini_set('session.use_cookies', '0');
ini_set('session.cache_limiter', '');
ini_set('session.gc_probability', '0');
ini_set('session.use_strict_mode', '0');
ini_set('session.serialize_handler', 'php');

define('AEGIS_MFA_GATE_PATH', dirname(__DIR__) . '/source/include/AegisMfaGate.php');

require __DIR__ . '/../source/include/AegisMfaInstall.php';

$pass = 0; $fail = 0;
function t(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; return; }
    $fail++;
    echo "FAIL  $name\n";
}

$AUTH  = $emhttp . '/auth-request.php';
$LOGIN = $emhttp . '/webGui/include/.login.php';
$FX    = __DIR__ . '/fixtures';

function reset_files(): void {
    global $AUTH, $LOGIN, $FX;
    copy("$FX/auth-request.vanilla.php", $AUTH);
    copy("$FX/login.vanilla.php", $LOGIN);
    @unlink($AUTH . '.aegis-bak');
    @unlink($LOGIN . '.aegis-bak');
}

function enable_mfa(bool $on): void {
    aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', ['enabled' => $on]);
    aegis_mfa_config(true);
}

reset_files();

t('fixtures lint clean', aegis_mfa_php_lint($AUTH) && aegis_mfa_php_lint($LOGIN));
t('php cli is not fpm', strpos(basename(aegis_mfa_php_cli()), 'fpm') === false);
t('not patched initially', !aegis_mfa_is_patched($AUTH) && !aegis_mfa_is_patched($LOGIN));
t('may patch recognised', aegis_mfa_may_patch($AUTH) && aegis_mfa_may_patch($LOGIN));

$res = aegis_mfa_install();
t('install ok', ($res['ok'] ?? false) === true);
t('install state patched', ($res['state'] ?? '') === 'patched');
t('auth now patched',  aegis_mfa_is_patched($AUTH));
t('login now patched', aegis_mfa_is_patched($LOGIN));
t('patched auth lints', aegis_mfa_php_lint($AUTH));
t('patched login lints', aegis_mfa_php_lint($LOGIN));
t('backups created', is_file($AUTH . '.aegis-bak') && is_file($LOGIN . '.aegis-bak'));
t('no temp litter',  !is_file($AUTH . '.aegis-tmp') && !is_file($LOGIN . '.aegis-tmp'));

$authbody = file_get_contents($AUTH);
t('hook calls aegis_mfa_passed', strpos($authbody, 'aegis_mfa_passed()') !== false);
t('hook is fail-open guarded', strpos($authbody, 'is_file($aegis_gate)') !== false
                            && strpos($authbody, 'catch (\\Throwable') !== false);

$res2 = aegis_mfa_install();
t('install idempotent', ($res2['ok'] ?? false) === true);
$state = aegis_mfa_patch_state();
t('patch_state full', $state['state'] === 'full' && $state['patched'] === 2);

$res3 = aegis_mfa_uninstall();
t('uninstall ok', ($res3['ok'] ?? false) === true);
t('auth unpatched',  !aegis_mfa_is_patched($AUTH));
t('login unpatched', !aegis_mfa_is_patched($LOGIN));
t('auth restored byte-exact',  hash_file('sha256', $AUTH)  === hash_file('sha256', "$FX/auth-request.vanilla.php"));
t('login restored byte-exact', hash_file('sha256', $LOGIN) === hash_file('sha256', "$FX/login.vanilla.php"));
t('backups removed', !is_file($AUTH . '.aegis-bak') && !is_file($LOGIN . '.aegis-bak'));

t('uninstall idempotent', (aegis_mfa_uninstall()['ok'] ?? false) === true);

reset_files();
t('structure alone decides patching', aegis_mfa_may_patch($AUTH) && aegis_mfa_may_patch($LOGIN));
$res = aegis_mfa_install();
t('installs on structure alone', ($res['ok'] ?? false) === true);
t('both patched',            aegis_mfa_patch_state()['state'] === 'full');
aegis_mfa_uninstall();

reset_files();
$body = file_get_contents($AUTH);
$body = "<?php\n// Unraid 7.4.0 - some new comment\n" . substr($body, 6);
$body = str_replace('$docroot = \'/usr/local/emhttp\';',
                    "\$docroot = '/usr/local/emhttp';\nfunction brandNewHelper() { return 1; }", $body);
file_put_contents($AUTH, $body);
t('unseen version differs',  hash_file('sha256', $AUTH) !== hash_file('sha256', "$FX/auth-request.vanilla.php"));
t('unseen version may patch', aegis_mfa_may_patch($AUTH));
$res = aegis_mfa_install();
t('unseen version installs', ($res['ok'] ?? false) === true);
t('unseen version patched',  aegis_mfa_is_patched($AUTH));
t('unseen still lints',      aegis_mfa_php_lint($AUTH));
aegis_mfa_uninstall();


$spec = aegis_mfa_patch_specs()['auth'];

reset_files();
file_put_contents($AUTH, str_replace(
    "    session_write_close();\n    http_response_code(200);\n    exit;",
    "    session_write_close(); http_response_code(200); exit;", file_get_contents($AUTH)));
t('anchor missing detected', aegis_mfa_structure_ok($spec) === 'anchor_missing');
t('anchor missing refuses',  !aegis_mfa_may_patch($AUTH));
$res = aegis_mfa_install();
t('install refuses anchorless', ($res['ok'] ?? true) === false);
t('refusal names cause', strpos($res['reason'] ?? '', 'anchor_missing') === 0);
t('file untouched', strpos(file_get_contents($AUTH), 'AEGIS_MFA_HOOK') === false);

reset_files();
file_put_contents($AUTH, str_replace('$_SESSION["unraid_login"]', '$_SESSION["something_else"]',
    file_get_contents($AUTH)));
t('signature missing detected', aegis_mfa_structure_ok($spec) === 'signature_missing');
t('signature missing refuses',  !aegis_mfa_may_patch($AUTH));

reset_files();
$dup = file_get_contents($AUTH);
$dup .= "\nfunction dupe() {\n    session_write_close();\n    http_response_code(200);\n    exit;\n}\n";
file_put_contents($AUTH, $dup);
t('anchor ambiguous detected', aegis_mfa_structure_ok($spec) === 'anchor_ambiguous');
t('anchor ambiguous refuses',  !aegis_mfa_may_patch($AUTH));

reset_files();
file_put_contents($AUTH, "<?php\n// AEGIS_MFA_HOOK_BEGIN stale\n" . substr(file_get_contents($AUTH), 6));
t('forbidden marker detected', aegis_mfa_structure_ok($spec) === 'already_patched');

reset_files();
file_put_contents($AUTH, file_get_contents($AUTH) . "\nthis is not php {{{\n");
t('invalid php detected', aegis_mfa_structure_ok($spec) === 'invalid_php');
t('invalid php refuses',  !aegis_mfa_may_patch($AUTH));

reset_files();
unlink($AUTH);
t('missing file detected', aegis_mfa_structure_ok($spec) === 'missing');
$res = aegis_mfa_install();
t('install refuses missing', ($res['ok'] ?? true) === false);

reset_files();
$before = file_get_contents($AUTH);
$badSpec = [
    'path'  => $AUTH,
    'edits' => [[
        'anchor'   => "    session_write_close();\n    http_response_code(200);\n    exit;",
        'hook'     => "    // AEGIS_MFA_HOOK_BEGIN\n    this is not php {{{ \n    // AEGIS_MFA_HOOK_END\n",
        'position' => 'before',
    ]],
];
$r = aegis_mfa_patch_file($badSpec);
t('bad patch returns false', $r === false);
t('bad patch rolled back', file_get_contents($AUTH) === $before);
t('bad patch left no marker', strpos(file_get_contents($AUTH), 'AEGIS_MFA_HOOK') === false);
t('bad patch cleaned backup', !is_file($AUTH . '.aegis-bak'));
t('bad patch no temp litter', !is_file($AUTH . '.aegis-tmp'));

reset_files();

file_put_contents($LOGIN, str_replace(
    "    if (\$_SESSION && !empty(\$_SESSION['unraid_user'])) {",
    "    if (false) {", file_get_contents($LOGIN)));
$res = aegis_mfa_install();
t('atomic install fails', ($res['ok'] ?? true) === false);
t('atomic auth NOT left patched', !aegis_mfa_is_patched($AUTH));
t('atomic no half-state', aegis_mfa_patch_state()['state'] === 'none');

reset_files();
$lspec = aegis_mfa_patch_specs()['login'];
t('fixture has two redirects', substr_count(file_get_contents($LOGIN), 'header("Location: /" . $start_page)') === 2);
t('login spec carries two edits', count($lspec['edits']) === 2);
foreach ($lspec['edits'] as $i => $e) {
    t("login anchor $i is unique", substr_count(file_get_contents($LOGIN), $e['anchor']) === 1);
}
t('two-redirect structure ok', aegis_mfa_structure_ok($lspec) === '');
t('two-redirect patches', aegis_mfa_patch_file($lspec) === true);
$body = file_get_contents($LOGIN);
t('gate hook patched exactly once', substr_count($body, 'AEGIS_MFA_HOOK_BEGIN') === 1 && substr_count($body, 'AEGIS_MFA_HOOK_END') === 1);
t('hold hook patched exactly once', substr_count($body, 'AEGIS_MFA_HOLD_BEGIN') === 1 && substr_count($body, 'AEGIS_MFA_HOLD_END') === 1);
t('two-redirect lints', aegis_mfa_php_lint($LOGIN));

t('gate hook sits before the logged-in check',
    strpos($body, 'AEGIS_MFA_HOOK_END') < strpos($body, "if (\$_SESSION && !empty(\$_SESSION['unraid_user'])) {"));
t('hook before first redirect',
    strpos($body, 'AEGIS_MFA_HOOK_BEGIN') < strpos($body, 'header("Location: /" . $start_page)'));
$pMark = strpos($body, "\$_SESSION['unraid_user'] = \$username;");
$pHold = strpos($body, 'AEGIS_MFA_HOLD_BEGIN');
t('hold hook follows the user marker', $pMark !== false && $pHold > $pMark);
t('hold hook runs before the session is written',
    strpos($body, 'AEGIS_MFA_HOLD_END') < strpos($body, 'session_regenerate_id(true);')
    && strpos($body, 'AEGIS_MFA_HOLD_END') < strpos($body, 'session_write_close();'));
t('hold hook is guarded', strpos($body, "function_exists('aegis_mfa_hold_session')") !== false);
t('patched login keeps its backup', file_get_contents($LOGIN . '.aegis-bak') === file_get_contents("$FX/login.vanilla.php"));
aegis_mfa_unpatch_file($lspec);
t('two-redirect unpatch clean', strpos(file_get_contents($LOGIN), 'AEGIS_MFA_HO') === false);
t('two-hook unpatch is byte-exact', file_get_contents($LOGIN) === file_get_contents("$FX/login.vanilla.php"));

reset_files();
enable_mfa(true);
$r = aegis_mfa_reconcile_patches();
t('reconcile enabled patches', ($r['ok'] ?? false) === true && aegis_mfa_is_patched($AUTH));

enable_mfa(false);
$r = aegis_mfa_reconcile_patches();
t('reconcile disabled unpatches', ($r['ok'] ?? false) === true && !aegis_mfa_is_patched($AUTH));

reset_files();
enable_mfa(true);
aegis_mfa_reconcile_patches();
t('reconcile patched pre-flag', aegis_mfa_is_patched($AUTH));
touch(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');
$r = aegis_mfa_reconcile_patches();
t('rescue flag unpatches', !aegis_mfa_is_patched($AUTH));
unlink(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');

reset_files();
enable_mfa(true);
aegis_mfa_reconcile_patches();
t('pre-update patched', aegis_mfa_is_patched($AUTH));

copy("$FX/auth-request.vanilla.php", $AUTH);
t('update removed patch', !aegis_mfa_is_patched($AUTH));
t('but login still patched (half)', aegis_mfa_is_patched($LOGIN));
t('state is partial now', aegis_mfa_patch_state()['state'] === 'partial');

$r = aegis_mfa_reconcile_patches();
t('reconcile re-patches auth', aegis_mfa_is_patched($AUTH));
t('healed to full', aegis_mfa_patch_state()['state'] === 'full');

reset_files();
enable_mfa(true);
aegis_mfa_reconcile_patches();

file_put_contents($AUTH, "<?php\n// brand new unraid auth, unknown layout\nhttp_response_code(200);\n");
t('update to unknown wipes auth patch', !aegis_mfa_is_patched($AUTH));
t('login patch survives', aegis_mfa_is_patched($LOGIN));

$r = aegis_mfa_reconcile_patches();
t('reconcile refuses broken structure', ($r['ok'] ?? true) === false);
t('reconcile removed surviving patch', !aegis_mfa_is_patched($LOGIN));
t('uniformly unpatched (fail-open)', aegis_mfa_patch_state()['state'] === 'none');


$NLOG = $work . '/notify.log';
file_put_contents(AEGIS_MFA_NOTIFY_BIN, "#!/bin/sh\necho \"\$@\" >> " . escapeshellarg($NLOG) . "\n");
chmod(AEGIS_MFA_NOTIFY_BIN, 0755);
@unlink($NLOG);
@unlink(AEGIS_MFA_STATE_DIR . '/notify.stamp');

reset_files();
enable_mfa(true);
$NOTIFY = (string)file_get_contents(AEGIS_MFA_NOTIFY_BIN);
$NSTAMP = AEGIS_MFA_STATE_DIR . '/notify.stamp';
file_put_contents(AEGIS_MFA_NOTIFY_BIN, $NOTIFY . "exit 1\n");
aegis_mfa_notify_patch_state();
t('an alert that was not sent leaves no stamp', count(@file($NLOG) ?: []) === 1 && !is_file($NSTAMP));
@unlink($NLOG);
file_put_contents(AEGIS_MFA_NOTIFY_BIN, $NOTIFY);
$um = umask(0);
aegis_mfa_notify_patch_state();
umask($um);
$log = @file($NLOG) ?: [];
t('notify alert fired once', count($log) === 1 && strpos($log[0], '-i alert') !== false);
t('notify stamp written',    is_file(AEGIS_MFA_STATE_DIR . '/notify.stamp'));
t('the stamp and the lock files are private', (fileperms($NSTAMP) & 0777) === 0600
    && (fileperms(AEGIS_MFA_STATE_DIR . '/config.json.lock') & 0777) === 0600);
aegis_mfa_notify_patch_state();
t('notify de-duped', count(@file($NLOG) ?: []) === 1);

$um = umask(0);
$res = aegis_mfa_install();
umask($um);
t('notify precondition patched', ($res['ok'] ?? false) === true);
t('so is the one that says the hold is ready', (fileperms(AEGIS_MFA_STATE_DIR . '/hold.ready') & 0777) === 0600);
file_put_contents(AEGIS_MFA_NOTIFY_BIN, "#!/bin/sh\nexit 1\n");
aegis_mfa_notify_patch_state();
t('an all-clear that was not sent keeps the stamp', is_file($NSTAMP) && count(@file($NLOG) ?: []) === 1);
file_put_contents(AEGIS_MFA_NOTIFY_BIN, $NOTIFY);
aegis_mfa_notify_patch_state();
$log = @file($NLOG) ?: [];
t('notify all-clear fired',  count($log) === 2 && strpos($log[1], 'restored') !== false);
t('notify stamp cleared',    !is_file(AEGIS_MFA_STATE_DIR . '/notify.stamp'));
aegis_mfa_notify_patch_state();
t('notify quiet when healthy', count(@file($NLOG) ?: []) === 2);

aegis_mfa_uninstall();
aegis_mfa_notify_patch_state();
t('notify re-alerts new incident', count(@file($NLOG) ?: []) === 3);

enable_mfa(false);
aegis_mfa_notify_patch_state();
t('notify silent on disable',        count(@file($NLOG) ?: []) === 3);
t('notify stamp cleared on disable', !is_file(AEGIS_MFA_STATE_DIR . '/notify.stamp'));

enable_mfa(true);
aegis_mfa_install();
aegis_mfa_notify_patch_state();
t('notify quiet without an enrolment file', count(@file($NLOG) ?: []) === 3);
file_put_contents(AEGIS_MFA_FLASH_DIR . '/secrets.json', '{"users":{"root":{"status":"enr');
aegis_mfa_notify_patch_state();
$log = @file($NLOG) ?: [];
t('notify alerts on an unreadable enrolment file', count($log) === 4 && strpos($log[3], '-i alert') !== false
    && strpos($log[3], 'secrets.json') !== false);
aegis_mfa_notify_patch_state();
t('notify de-duped for the file',    count(@file($NLOG) ?: []) === 4);
file_put_contents(AEGIS_MFA_FLASH_DIR . '/secrets.json', '{"users":{}}');
aegis_mfa_notify_patch_state();
$log = @file($NLOG) ?: [];
t('notify all-clear once the file reads', count($log) === 5 && strpos($log[4], 'restored') !== false);
unlink(AEGIS_MFA_FLASH_DIR . '/secrets.json');

$CFG = AEGIS_MFA_FLASH_DIR . '/config.json';
$cfgKeep = (string)file_get_contents($CFG);
file_put_contents($CFG, rtrim($cfgKeep, "}\n \t"));
aegis_mfa_config(true);
aegis_mfa_notify_patch_state();
$log = @file($NLOG) ?: [];
t('notify alerts on an unreadable settings file', count($log) === 6 && strpos($log[5], '-i alert') !== false
    && strpos($log[5], 'config.json') !== false && strpos($log[5], 'secrets.json') === false);
aegis_mfa_notify_patch_state();
t('notify de-duped for the settings file', count(@file($NLOG) ?: []) === 6);
file_put_contents($CFG, $cfgKeep);
aegis_mfa_config(true);
aegis_mfa_notify_patch_state();
$log = @file($NLOG) ?: [];
t('notify all-clear once the settings file reads', count($log) === 7 && strpos($log[6], 'restored') !== false
    && !is_file(AEGIS_MFA_STATE_DIR . '/notify.stamp'));

aegis_mfa_uninstall();
enable_mfa(false);
aegis_mfa_notify_patch_state();
file_put_contents($CFG, '{"enabled": false,');
aegis_mfa_config(true);
aegis_mfa_notify_patch_state();
t('notify alerts on an unreadable settings file with MFA off too', count(@file($NLOG) ?: []) === 8);
enable_mfa(false);
aegis_mfa_notify_patch_state();
t('notify quiet when that file reads again and MFA is off', count(@file($NLOG) ?: []) === 8
    && !is_file(AEGIS_MFA_STATE_DIR . '/notify.stamp'));

$SRC  = dirname(__DIR__) . '/source';
$PLUG = $work . '/plugin';
$whole = function () use ($SRC, $PLUG) {
    wipe($PLUG);
    mkdir($PLUG . '/include/vendor', 0700, true);
    copy($SRC . '/challenge.view.php', $PLUG . '/challenge.view.php');
    foreach (array_merge(glob($SRC . '/include/*.php'), glob($SRC . '/include/vendor/*.php')) as $f) {
        copy($f, $PLUG . substr($f, strlen($SRC)));
    }
};
$damage = function (string $f, string $how) use ($PLUG): void {
    $p = "$PLUG/$f";
    if ($how === 'missing') unlink($p);
    else file_put_contents($p, $how === 'cut' ? substr((string)file_get_contents($p), 0, (int)(filesize($p) * .6)) : '');
};
$pass_files = function () use ($work, $NLOG): array {
    @unlink($NLOG);
    @unlink(AEGIS_MFA_STATE_DIR . '/notify.stamp');
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' files ' . escapeshellarg($work) . ' 2>&1', $out, $rc);
    return [$rc, json_decode(implode('', $out), true), @file($NLOG) ?: []];
};
reset_files();
enable_mfa(true);
$whole();
t('plugin files: a whole copy is patched, no alert', $pass_files() === [0, [true, 'patched', 'full'], []]);
$vanilla = [file_get_contents("$FX/auth-request.vanilla.php"), file_get_contents("$FX/login.vanilla.php")];
foreach (['include/AegisMfaGate.php', 'include/AegisMfaTotp.php', 'include/AegisMfaWebauthn.php', 'include/AegisMfaEnroll.php',
          'include/AegisMfaShell.php', 'challenge.view.php'] as $f) {
    foreach (['missing', 'empty', 'cut'] as $how) {
        $whole();
        $damage($f, $how);
        [$rc, $r, $log] = $pass_files();
        t("plugin files: $f $how takes the patches out and alerts", $rc === 0 && $r === [false, 'plugin_files', 'none']
            && [file_get_contents($AUTH), file_get_contents($LOGIN)] === $vanilla
            && count($log) === 1 && strpos($log[0], 'files of the plugin are missing or damaged') !== false);
        $whole();
        $pass_files();
    }
}
$secrets = AEGIS_MFA_FLASH_DIR . '/secrets.json';
$wizard  = ['include/setup.php', 'include/AegisMfaQr.php', 'include/vendor/qrcode.php'];
foreach ([['pending', time() + 9999], ['pending', time() - 9999]] as [$status, $until]) {
    aegis_mfa_write_json($secrets, ['users' => ['root' => ['status' => $status, 'grace_until' => $until], 'media' => ['status' => 'enrolled']]]);
    $state = aegis_mfa_user_status('root');
    foreach ($wizard as $f) {
        foreach (['missing', 'empty', 'cut'] as $how) {
            $whole();
            $damage($f, $how);
            [$rc, $r, $log] = $pass_files();
            t("plugin files: $f $how with root $state takes the patches out and alerts", $rc === 0 && $r === [false, 'plugin_files', 'none']
                && count($log) === 1 && strpos($log[0], 'files of the plugin are missing or damaged') !== false);
            $whole();
            $pass_files();
        }
    }
}
aegis_mfa_write_json($secrets, ['users' => ['root' => ['status' => 'enrolled'], 'media' => ['status' => 'pending', 'grace_until' => 5]]]);
foreach ($wizard as $f) {
    $whole();
    $damage($f, 'cut');
    t("plugin files: $f cut does not touch the login of a root that is set up", $pass_files() === [0, [true, 'patched', 'full'], []]);
}
$whole();
$damage('include/AegisMfaShell.php', 'cut');
t('plugin files: a login file still counts for a root that is set up', $pass_files()[1] === [false, 'plugin_files', 'none']);
unlink($secrets);
$whole();
$pass_files();
$code = (string)file_get_contents($SRC . '/include/AegisMfaInstall.php');
foreach (['Helpers', 'Totp', 'Webauthn', 'Gate', 'Enroll', 'Shell'] as $f) {
    preg_match_all('/^function (\w+)\(/m', (string)file_get_contents("$SRC/include/AegisMfa$f.php"), $m);
    t("plugin files: the check asks for the last function of AegisMfa$f.php", strpos($code, "'" . end($m[1]) . "'") !== false);
}
$end = 'aegis_mfa_shell_close($amfaFoot);';
t('plugin files: and for the last line of the code page', strpos($code, "'$end'") !== false
    && substr(rtrim((string)file_get_contents($SRC . '/challenge.view.php')), -strlen($end)) === $end);
$end = 'aegis_mfa_shell_close();';
$setup = rtrim((string)file_get_contents($SRC . '/include/setup.php'));
t('plugin files: and for the last line of the wizard', strpos($code, "'$end'") !== false
    && substr($setup, -strlen($end)) === $end && substr_count($setup, $end) === 1);
preg_match_all('/^(?:function|class) (\w+)/m', (string)file_get_contents($SRC . '/include/AegisMfaQr.php'), $m);
t('plugin files: and for the last function of AegisMfaQr.php', strpos($code, "function_exists('" . end($m[1]) . "')") !== false);
preg_match_all('/^class (\w+)/m', (string)file_get_contents($SRC . '/include/vendor/qrcode.php'), $m);
t('plugin files: and for the last class of the QR library', strpos($code, "class_exists('" . end($m[1]) . "', false)") !== false);
t('plugin files: whole again, patched again', $pass_files() === [0, [true, 'patched', 'full'], []]);
wipe($PLUG);

if (is_executable('/bin/bash')) {
    $CRON = $work . '/cron';
    $shim = $work . '/bin';
    @mkdir($shim, 0700, true);
    file_put_contents($shim . '/logger', "#!/bin/sh\necho \"LOG \$*\" >> " . escapeshellarg($NLOG) . "\n");
    chmod($shim . '/logger', 0755);
    $cron = function (string $php) use ($CRON, $shim, $NLOG): array {
        @unlink($NLOG);
        file_put_contents($shim . '/php', "#!/bin/sh\n$php\n");
        chmod($shim . '/php', 0755);
        exec('PATH=' . escapeshellarg($shim) . ':$PATH /bin/bash ' . escapeshellarg($CRON) . ' 2>&1', $out, $rc);
        clearstatcache();
        return [$rc, $out, array_map(function ($l) { return explode(' ', $l)[0]; }, @file($NLOG) ?: [])];
    };
    file_put_contents($CRON, str_replace(['/usr/bin/php', '/var/local/aegis.mfa', '/usr/local/emhttp/webGui/scripts/notify'],
        [$shim . '/php', AEGIS_MFA_STATE_DIR, AEGIS_MFA_NOTIFY_BIN], (string)file_get_contents($SRC . '/scripts/aegis-mfa-cron')));
    @unlink($NSTAMP);
    t('cron: a pass that ends well says nothing', $cron('exit 0') === [0, [], []] && !is_file($NSTAMP));
    file_put_contents(AEGIS_MFA_NOTIFY_BIN, $NOTIFY . "exit 1\n");
    t('cron: php that stops is logged, and an alert that was not sent is tried again', $cron('exit 255') === [0, [], ['LOG', '-e']]
        && !is_file($NSTAMP) && $cron('exit 255') === [0, [], ['LOG', '-e']]);
    file_put_contents(AEGIS_MFA_NOTIFY_BIN, $NOTIFY);
    t('cron: php that stops is logged and alerted once', $cron('exit 255') === [0, [], ['LOG', '-e']]
        && strpos((string)file_get_contents($NLOG), 'exit code 255') !== false && is_file($NSTAMP)
        && (fileperms($NSTAMP) & 0777) === 0600 && $cron('exit 255') === [0, [], []]);
    @unlink($NSTAMP);
}

reset_files();
enable_mfa(false);
$pfa = md5_file($AUTH); $pfl = md5_file($LOGIN);
$pf = aegis_mfa_preflight();
t('preflight passes on vanilla', ($pf['ok'] ?? false) === true);
t('preflight live untouched', md5_file($AUTH) === $pfa && md5_file($LOGIN) === $pfl);
$names = array_column($pf['checks'], 'name');
t('preflight ran both rehearsals', count(preg_grep('/^rehearsal:/', $names)) === 2);
t('preflight looks at the files of the plugin', in_array('plugin_files', $names, true));
t('preflight left no temp litter', glob(sys_get_temp_dir() . '/aegis-mfa-preflight-*') === []);

file_put_contents($AUTH, str_replace('session_write_close();', 'session_wc();', file_get_contents($AUTH)));
$pfa = md5_file($AUTH);
$pf = aegis_mfa_preflight();
t('preflight fails on broken anchor', ($pf['ok'] ?? true) === false);
$badnames = [];
foreach ($pf['checks'] as $c) { if (!$c['ok']) $badnames[] = $c['name'] . '=' . $c['detail']; }
t('preflight names the reason', strpos(implode(',', $badnames), 'anchor_missing') !== false);
t('preflight broken file untouched', md5_file($AUTH) === $pfa);
reset_files();

enable_mfa(true);
aegis_mfa_install();
$pf = aegis_mfa_preflight();
t('preflight ok when patched', ($pf['ok'] ?? false) === true);
t('preflight skips rehearsal when patched',
    count(preg_grep('/^rehearsal:/', array_column($pf['checks'], 'name'))) === 0);
aegis_mfa_uninstall();
enable_mfa(false);

$flagLine = function (array $pf): string {
    foreach ($pf['checks'] as $c) if ($c['name'] === 'disable_flag') return $c['detail'];
    return '';
};
$pf = aegis_mfa_preflight();
t('preflight without a DISABLE.flag', ($pf['ok'] ?? false) === true && $flagLine($pf) === 'absent');
file_put_contents(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag', '1');
$pf = aegis_mfa_preflight();
t('preflight names a DISABLE.flag and does not fail on it', ($pf['ok'] ?? false) === true
    && $flagLine($pf) === 'present, enabling removes it');
@unlink(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');

reset_files();
enable_mfa(true);
aegis_mfa_install();
$specs = aegis_mfa_patch_specs();
t('fresh patch is current', aegis_mfa_hook_current($specs['auth']) && aegis_mfa_hook_current($specs['login']));

$body = file_get_contents($AUTH);
$stale = preg_replace(
    '/(AEGIS_MFA_HOOK_BEGIN).*?(\/\/ AEGIS_MFA_HOOK_END)/s',
    "$1\n    \$x = 1;  // hook from an older release\n    $2",
    $body, 1);
file_put_contents($AUTH, $stale);
t('stale hook still has markers', aegis_mfa_is_patched($AUTH));
t('stale hook detected',          !aegis_mfa_hook_current($specs['auth']));
t('stale hook: other file fine',  aegis_mfa_hook_current($specs['login']));

$res = aegis_mfa_reconcile_patches();
t('upgrade reconcile ok',      ($res['ok'] ?? false) === true);
t('stale hook refreshed',      aegis_mfa_hook_current($specs['auth']));
t('refreshed file lints',      aegis_mfa_php_lint($AUTH));
t('old hook body gone',        strpos(file_get_contents($AUTH), 'older release') === false);
t('refresh kept one hook',     substr_count(file_get_contents($AUTH), 'AEGIS_MFA_HOOK_BEGIN') === 1);
t('refresh left backup',       is_file($AUTH . '.aegis-bak'));
t('refresh no temp litter',    !is_file($AUTH . '.aegis-tmp'));

aegis_mfa_uninstall();
t('refreshed file restores clean', file_get_contents($AUTH) === file_get_contents("$FX/auth-request.vanilla.php"));
enable_mfa(false);
reset_files();
$STAMP = AEGIS_MFA_STATE_DIR . '/hold.ready';
$HOLD  = aegis_mfa_hold_key();
$VANILLA = file_get_contents("$FX/login.vanilla.php");

function put_session(string $id, array $data, int $age = 0): string {
    session_id($id);
    session_start();
    $_SESSION = $data;
    session_write_close();
    $p = AEGIS_MFA_SESSION_DIR . '/sess_' . $id;
    if ($age > 0) touch($p, time() - $age, time() - $age);
    clearstatcache();
    return $p;
}
function get_session(string $id): array {
    session_id($id);
    session_start();
    $d = $_SESSION;
    session_write_close();
    return $d;
}
function raw_session(string $id): string {
    return (string)file_get_contents(AEGIS_MFA_SESSION_DIR . '/sess_' . $id);
}
function wipe_sessions(): void {
    foreach (glob(AEGIS_MFA_SESSION_DIR . '/*') ?: [] as $f) @unlink($f);
}
function guard(array $cfg): void {
    aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', $cfg);
    aegis_mfa_config(true);
}

reset_files();
@unlink($STAMP);
enable_mfa(true);
$res = aegis_mfa_install();
t('install marks the hooks ready',        ($res['ok'] ?? false) === true && is_file($STAMP));
$PATCHED = file_get_contents($LOGIN);
t('login carries a gate and a hold block', count(aegis_mfa_hook_blocks($PATCHED)) === 2);
t('auth carries one block',               count(aegis_mfa_hook_blocks(file_get_contents($AUTH))) === 1);
aegis_mfa_uninstall();
t('uninstall clears the ready mark',      !is_file($STAMP));

reset_files();
file_put_contents($LOGIN, str_replace("\$_SESSION['unraid_user'] = \$username;",
    "\$_SESSION['unraid_user'] = \$name;", $VANILLA));
$res = aegis_mfa_install();
t('missing user line refuses',            ($res['ok'] ?? true) === false && ($res['reason'] ?? '') === 'anchor_missing:login');
t('missing user line leaves both files stock', !aegis_mfa_is_patched($AUTH) && !aegis_mfa_is_patched($LOGIN));
t('missing user line: not ready',         !is_file($STAMP));

reset_files();
file_put_contents($LOGIN, str_replace("        session_regenerate_id(true);\n",
    "        session_regenerate_id(true);\n        \$_SESSION['unraid_user'] = \$username;\n", $VANILLA));
$res = aegis_mfa_install();
t('second user line refuses',             ($res['reason'] ?? '') === 'anchor_ambiguous:login' && !is_file($STAMP));

$gatePath = aegis_mfa_gate_path();
$oldHook =
    "        // AEGIS_MFA_HOOK_BEGIN\n" .
    "        \$aegis_gate = '$gatePath';\n" .
    "        if (is_file(\$aegis_gate)) {\n" .
    "            try {\n" .
    "                require_once \$aegis_gate;\n" .
    "                if (function_exists('aegis_mfa_passed') && aegis_mfa_passed() === false) {\n" .
    "                    include dirname(\$aegis_gate, 2) . '/challenge.view.php';\n" .
    "                    exit;\n" .
    "                }\n" .
    "            } catch (\\Throwable \$e) { /* fail-open */ }\n" .
    "        }\n" .
    "        // AEGIS_MFA_HOOK_END";
$loginSpec = aegis_mfa_patch_specs()['login'];
$anchor    = $loginSpec['edits'][0]['anchor'];
$holdEdit  = $loginSpec['edits'][1];
$OLD       = str_replace($anchor, $anchor . "\n" . $oldHook, $VANILLA);
$OLD_HOLD  = str_replace($holdEdit['anchor'], $holdEdit['anchor'] . "\n" . $holdEdit['hook'], $OLD);
$ONLY_HOLD = str_replace($holdEdit['anchor'], $holdEdit['anchor'] . "\n" . $holdEdit['hook'], $VANILLA);
$ONLY_GATE = str_replace($anchor, $loginSpec['edits'][0]['hook'] . "\n" . $anchor, $VANILLA);
t('old layout fixture differs from the new', $OLD !== $PATCHED && substr_count($OLD, 'AEGIS_MFA_HOOK_BEGIN') === 1);

foreach ([
    'layout of the last release'       => [$OLD, $VANILLA],
    'old layout after a downgrade'     => [$OLD_HOLD, $ONLY_HOLD],
    'hold block left by a downgrade'   => [$ONLY_HOLD, null],
    'gate block without the hold block' => [$ONLY_GATE, $VANILLA],
] as $label => [$body, $bak]) {
    reset_files();
    @unlink($STAMP);
    aegis_mfa_install();
    aegis_mfa_hold_stamp(false);
    file_put_contents($LOGIN, $body);
    if ($bak === null) @unlink($LOGIN . '.aegis-bak'); else file_put_contents($LOGIN . '.aegis-bak', $bak);
    t("$label: seen as patched",          aegis_mfa_is_patched($LOGIN));
    t("$label: seen as stale",            !aegis_mfa_hook_current($loginSpec));
    $res = aegis_mfa_install();
    t("$label: refresh ok",               ($res['ok'] ?? false) === true);
    t("$label: ends on the new layout",   file_get_contents($LOGIN) === $PATCHED);
    t("$label: backup is the stock file", file_get_contents($LOGIN . '.aegis-bak') === $VANILLA);
    t("$label: auth hook untouched",      aegis_mfa_hook_current(aegis_mfa_patch_specs()['auth']));
    t("$label: ready after the refresh",  is_file($STAMP));
    aegis_mfa_uninstall();
    t("$label: uninstall restores stock", file_get_contents($LOGIN) === $VANILLA);
}

reset_files();
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['users' => [
    'root'    => ['status' => 'enrolled', 'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'],
    'lazaros' => ['status' => 'pending', 'grace_until' => time() + 3600],
    'late'    => ['status' => 'pending', 'grace_until' => time() - 10],
]]);
$ON = ['enabled' => true, 'enforce_after' => 0, 'trust_lan' => ['10.0.0.0/24']];
guard($ON);

$now = time();
$in  = ['unraid_login' => $now, 'unraid_user' => 'root'];
function seed(): void {
    global $now, $in;
    wipe_sessions();
    put_session('plain',    $in, 900);
    put_session('verified', $in + ['aegis_mfa' => ['verified' => true, 'user' => 'root', 'at' => $now]], 900);
    put_session('nudged',   $in + ['aegis_mfa' => ['user' => 'root', 'nudged' => $now]], 900);
    put_session('other',    $in + ['aegis_mfa' => ['verified' => true, 'user' => 'lazaros', 'at' => $now]], 900);
    put_session('pending',  ['unraid_login' => $now, 'unraid_user' => 'lazaros'], 900);
    put_session('late',     ['unraid_login' => $now, 'unraid_user' => 'late'], 900);
    put_session('unknown',  ['unraid_login' => $now, 'unraid_user' => 'nobody'], 900);
    put_session('nologin',  ['unraid_user' => 'root'], 900);
    put_session('trusted',  $in + ['amfa_trusted' => '10.0.0.7'], 900);
    put_session('strayip',  $in + ['amfa_trusted' => '192.0.2.1'], 900);
    put_session('extra',    ['csrf' => 'abc'] + $in + ['note' => 'unraid_user here'], 900);
    put_session('forged',   $in + ['note' => 'x";aegis_mfa|a:3:{s:8:"verified";b:1;s:4:"user";s:4:"root";s:2:"at";i:1;}amfa_trusted|s:8:"10.0.0.7";'], 900);
    put_session('object',   $in + ['thing' => new stdClass()], 900);
    put_session('fresh',    $in);
}
$DUE  = ['plain', 'nudged', 'other', 'late', 'strayip', 'extra', 'forged'];
$KEEP = ['verified', 'pending', 'unknown', 'nologin', 'trusted', 'object'];
function on_hold(string $id): bool {
    return strpos(raw_session($id), 'unraid_user') === false && strpos(raw_session($id), 'amfa_onhold|') !== false;
}

seed();
t('decode reads a session file as PHP wrote it', aegis_mfa_session_decode(raw_session('extra'))
    === ['csrf' => 'abc', 'unraid_login' => $now, 'unraid_user' => 'root', 'note' => 'unraid_user here']);
$odd = ['k' => ['a|b;c"d}e' => [1, -2, 3.5, true, false, null, ''], 'y' => "quote\" brace} bar| semi; \u{3b1}\u{3b2}"], 'n' => null, 'z' => []];
put_session('odd', $odd);
t('decode survives nesting and awkward characters', aegis_mfa_session_decode(raw_session('odd')) === $odd);
unlink(AEGIS_MFA_SESSION_DIR . '/sess_odd');
t('decode of an empty file is an empty session', aegis_mfa_session_decode('') === []);
t('decode gives up on an object',           aegis_mfa_session_decode(raw_session('object')) === null);
t('decode gives up on junk',                aegis_mfa_session_decode('unraid_user') === null
    && aegis_mfa_session_decode('k|s:99:"short";') === null && aegis_mfa_session_decode('k|a:2:{i:0;i:1;}') === null
    && aegis_mfa_session_decode('k|x:1;') === null && aegis_mfa_session_decode('k|s:99999999999:"a";') === null);
$forged = aegis_mfa_session_decode(raw_session('forged'));
t('markers inside a text value are text',   is_array($forged) && !isset($forged['aegis_mfa']) && !isset($forged['amfa_trusted'])
    && array_keys($forged) === ['unraid_login', 'unraid_user', 'note']);

$before = filemtime(AEGIS_MFA_SESSION_DIR . '/sess_plain');
$size   = filesize(AEGIS_MFA_SESSION_DIR . '/sess_extra');
t('sweep with an idle limit skips a fresh session', aegis_mfa_sessions_hold_due(600) === count($DUE));
clearstatcache();
foreach ($DUE as $id)  t("sweep holds: $id",  on_hold($id));
foreach ($KEEP as $id) t("sweep leaves: $id", strpos(raw_session($id), 'amfa_onhold|') === false);
t('fresh session left for the gate',      !on_hold('fresh'));
t('sweep keeps the file time',            filemtime(AEGIS_MFA_SESSION_DIR . '/sess_plain') === $before);
t('sweep keeps the file size',            filesize(AEGIS_MFA_SESSION_DIR . '/sess_extra') === $size);
t('held file reads back for PHP',         get_session('plain') === ['unraid_login' => $now, $HOLD => 'root']);
t('held file keeps the other keys',       (get_session('extra')['csrf'] ?? '') === 'abc');
t('second sweep finds nothing',           aegis_mfa_sessions_hold_due(600) === 0);
t('sweep without a limit takes the fresh one', aegis_mfa_sessions_hold_due() === 1 && on_hold('fresh'));

t('release frees every held session',     aegis_mfa_sessions_release() === count($DUE) + 1);
t('released file reads back for PHP',     get_session('fresh') === $in);
t('release restores the data as it was',  (get_session('extra')['note'] ?? '') === 'unraid_user here');
t('second release finds nothing',         aegis_mfa_sessions_release() === 0);

seed();
$lock = fopen(AEGIS_MFA_SESSION_DIR . '/sess_plain', 'r+');
flock($lock, LOCK_EX);
t('session in use is skipped',            aegis_mfa_sessions_hold_due() === count($DUE) && !on_hold('plain'));
flock($lock, LOCK_UN);
fclose($lock);
t('session picked up once it is free',    aegis_mfa_sessions_hold_due() === 1 && on_hold('plain'));

wipe_sessions();
$outside = $work . '/outside';
file_put_contents($outside, 'unraid_login|i:1;unraid_user|s:4:"root";');
symlink($outside, AEGIS_MFA_SESSION_DIR . '/sess_link');
file_put_contents(AEGIS_MFA_SESSION_DIR . '/notes', 'unraid_login|i:1;unraid_user|s:4:"root";');
mkdir(AEGIS_MFA_SESSION_DIR . '/sess_dir');
t('sweep ignores links, folders and other files', aegis_mfa_sessions_hold_due() === 0
    && strpos(file_get_contents($outside), 'unraid_user') !== false
    && strpos(file_get_contents(AEGIS_MFA_SESSION_DIR . '/notes'), 'unraid_user') !== false);
rmdir(AEGIS_MFA_SESSION_DIR . '/sess_dir');
unlink(AEGIS_MFA_SESSION_DIR . '/sess_link');

put_session('both', $in + [$HOLD => 'root']);
t('release leaves a session that has its user', aegis_mfa_sessions_release() === 0);

wipe_sessions();
$S = AEGIS_MFA_SESSION_DIR . '/sess_';
put_session('in', ['unraid_login' => $now, 'unraid_user' => 'root', 'aegis_mfa' => ['verified' => true, 'user' => 'root', 'at' => $now]]);
put_session('waiting', ['unraid_login' => $now, $HOLD => 'root']);
put_session('pw', ['unraid_login' => $now, 'unraid_user' => 'root', 'csrf' => 'abc']);
put_session('alice', ['unraid_login' => $now, 'unraid_user' => 'alice', 'note' => 'root']);
put_session('nested', ['unraid_login' => $now, 'data' => ['unraid_user' => 'root']]);
put_session('anon', []);
file_put_contents($S . 'torn', 'unraid_login|i:1;unraid_user|s:4:"ro');
symlink($outside, $S . 'link');
file_put_contents(AEGIS_MFA_SESSION_DIR . '/notes', 'unraid_login|i:1;unraid_user|s:4:"root";');
put_session('mine', ['unraid_login' => $now, 'unraid_user' => 'root']);
t('sign-out with no name does nothing', aegis_mfa_sessions_end('') === 0 && is_file($S . 'in'));
t('sign-out of an account nobody is signed in as does nothing', aegis_mfa_sessions_end('bob') === 0 && is_file($S . 'in'));
t('sign-out ends every other session of the account', aegis_mfa_sessions_end('root') === 3
    && !is_file($S . 'in') && !is_file($S . 'waiting') && !is_file($S . 'pw'));
t('second sign-out finds nothing', aegis_mfa_sessions_end('root') === 0);
t('sign-out keeps the session that asked', is_file($S . 'mine') && get_session('mine')['unraid_user'] === 'root');
t('sign-out keeps other accounts', get_session('alice') === ['unraid_login' => $now, 'unraid_user' => 'alice', 'note' => 'root']);
t('sign-out keeps a session that only mentions the name', is_file($S . 'nested') && is_file($S . 'anon'));
t('sign-out leaves what it cannot read, links and other files', is_file($S . 'torn') && is_link($S . 'link')
    && is_file($outside) && is_file(AEGIS_MFA_SESSION_DIR . '/notes'));
t('sign-out from a session of another account ends the one that asked before', aegis_mfa_sessions_end('root') === 1
    && !is_file($S . 'mine'));
put_session('busy', ['unraid_login' => $now, 'unraid_user' => 'root']);
put_session('mine', ['unraid_login' => $now, 'unraid_user' => 'root']);
$lock = fopen($S . 'busy', 'r+');
flock($lock, LOCK_EX);
t('sign-out does not wait for a session that is in use', aegis_mfa_sessions_end('root') === 1 && !is_file($S . 'busy'));
fwrite($lock, 'unraid_login|i:1;unraid_user|s:4:"root";');
flock($lock, LOCK_UN);
fclose($lock);
clearstatcache();
t('what that request writes as it ends does not bring the session back', !is_file($S . 'busy') && is_file($S . 'mine'));
unlink($S . 'link');
wipe_sessions();
t('swap refuses keys of different length', aegis_mfa_session_file_swap(
    AEGIS_MFA_SESSION_DIR . '/sess_both', 'unraid_user', 'short', function () { return true; }) === false);

seed();
guard(['trusted_proxies' => ['10.0.0.7']] + $ON);
t('a session trusted under a listed proxy address is held', aegis_mfa_sessions_hold_due() === count($DUE) + 2
    && on_hold('trusted') && on_hold('fresh'));
guard($ON);

seed();
guard(['enabled' => false] + $ON);
t('sweep does nothing while disabled',    aegis_mfa_sessions_hold_due() === 0);
guard(['enforce_after' => time() + 3600] + $ON);
t('sweep does nothing in dry-run',        aegis_mfa_sessions_hold_due() === 0);
guard($ON);

seed();
@unlink($STAMP);
t('sync without patches holds nothing',   aegis_mfa_sessions_sync() === ['held' => 0, 'released' => 0]);
$res = aegis_mfa_reconcile_patches(600);
t('reconcile reports the sessions',       ($res['sessions'] ?? null) === ['held' => count($DUE), 'released' => 0]);
t('reconcile without a limit takes the rest', (aegis_mfa_reconcile_patches()['sessions']['held'] ?? -1) === 1);
unlink($STAMP);
t('sync releases when the hooks are not ready', aegis_mfa_sessions_sync() === ['held' => 0, 'released' => count($DUE) + 1]);
aegis_mfa_install();
t('sync holds again once ready',          aegis_mfa_sessions_sync()['held'] === count($DUE) + 1);

if (is_executable('/bin/bash')) {
    $inc = $work . '/inc';
    @mkdir($inc, 0700, true);
    $defs = '';
    foreach (['AEGIS_MFA_EMHTTP', 'AEGIS_MFA_FLASH_DIR', 'AEGIS_MFA_STATE_DIR', 'AEGIS_MFA_SESSION_DIR', 'AEGIS_MFA_GATE_PATH'] as $c) {
        $defs .= " defined('$c') || define('$c', " . var_export(constant($c), true) . ');';
    }
    foreach (['AegisMfaAdmin.php', 'AegisMfaInstall.php'] as $f) {
        file_put_contents($inc . '/' . $f, '<?php' . $defs
            . ' require ' . var_export(dirname(__DIR__) . '/source/include/' . $f, true) . ';');
    }
    $cli = $work . '/aegis-mfa';
    file_put_contents($cli, preg_replace(['/^PHP=.*$/m', '/^INC=.*$/m'], ['PHP=' . PHP_BINARY, 'INC=' . $inc],
        (string)file_get_contents(dirname(__DIR__) . '/source/scripts/aegis-mfa')));
    t('before the proxy is listed its sessions pass as trusted', !on_hold('trusted') && on_hold('plain'));
    $out = [];
    exec('/bin/bash ' . escapeshellarg($cli) . ' proxies 10.0.0.7 2>&1', $out, $rc);
    aegis_mfa_config(true);
    t('cli proxies holds the sessions that came in under that address', $rc === 0
        && $out === ['trusted proxies: 10.0.0.7'] && on_hold('trusted') && !on_hold('verified'));
    seed();
    guard($ON);
    aegis_mfa_sessions_sync();
}
file_put_contents($AUTH, file_get_contents("$FX/auth-request.vanilla.php"));
t('sync releases on a partial patch',     aegis_mfa_sessions_sync()['released'] === count($DUE) + 1);
aegis_mfa_install();
aegis_mfa_sessions_sync();
guard(['enabled' => false] + $ON);
$res = aegis_mfa_reconcile_patches();
t('disable unpatches and releases',       ($res['action'] ?? '') === 'disabled'
    && ($res['sessions']['released'] ?? -1) === count($DUE) + 1 && !is_file($STAMP));
t('nothing left on hold after disable',   !on_hold('plain') && get_session('plain') === $in);

$cfgFile  = AEGIS_MFA_FLASH_DIR . '/config.json';
$secFile  = AEGIS_MFA_FLASH_DIR . '/secrets.json';
$flagFile = AEGIS_MFA_FLASH_DIR . '/DISABLE.flag';
$flash = function () use ($cfgFile, $secFile, $flagFile) {
    clearstatcache();
    return [file_get_contents($cfgFile), fileinode($cfgFile), file_get_contents($secFile), fileinode($secFile), is_file($flagFile)];
};
$breakAuth = function () use ($AUTH) {
    file_put_contents($AUTH, str_replace("    http_response_code(200);\n    exit;", "    http_response_code(200); exit;", file_get_contents($AUTH)));
};
reset_files();
$breakAuth();
guard(['enabled' => false, 'enforce_after' => 0]);
aegis_mfa_save_failed('');
$was = $flash();
$sw = aegis_mfa_switch_on();
t('switch on refuses when a login file is not in shape', $sw === ['ok' => false, 'reason' => 'anchor_missing:auth',
    'flag_removed' => false, 'added' => [], 'sessions' => ['held' => 0, 'released' => 0]]);
t('a refused switch on writes nothing', $flash() === $was && aegis_mfa_config(true)['enabled'] === false
    && aegis_mfa_config(true)['enforce_after'] === 0 && aegis_mfa_save_failed() === '');
t('and leaves the login files alone', !aegis_mfa_is_patched($AUTH) && file_get_contents($LOGIN) === $VANILLA && !is_file($STAMP));
touch($flagFile);
$was = $flash();
$sw = aegis_mfa_switch_on();
t('a refused switch on keeps DISABLE.flag', $sw['ok'] === false && $sw['flag_removed'] === false && $flash() === $was);
unlink($flagFile);

reset_files();
guard(['enforce_after' => 5000] + $ON);
aegis_mfa_install();
seed();
aegis_mfa_sessions_sync();
reset_files();
$breakAuth();
$was = $flash();
$sw = aegis_mfa_switch_on();
t('a refused switch on leaves a server that is already enabled as it is', $sw['ok'] === false && $flash() === $was && aegis_mfa_enabled());
t('and lets go of the sessions it can no longer guard', !on_hold('plain') && get_session('plain') === $in);

$list = function (string $db): array {
    return $db === 'passwd'
        ? ['root:x:0:0::/root:/bin/bash', 'lazaros:x:1000:100::/home/lazaros:/bin/bash', 'late:x:1001:100::/home/late:/bin/bash']
        : ['root:$6$a$h:19000:0:99999:7:::', 'lazaros:$6$b$h:19000:0:99999:7:::', 'late:$6$c$h:19000:0:99999:7:::'];
};
reset_files();
guard(['enabled' => false, 'enforce_after' => 5000, 'trust_lan' => ['10.0.0.0/24']]);
seed();
touch($flagFile);
$sw = aegis_mfa_switch_on($list);
clearstatcache();
t('switch on patches the login files and enables', $sw['ok'] === true && $sw['reason'] === '' && aegis_mfa_is_patched($AUTH)
    && aegis_mfa_is_patched($LOGIN) && is_file($STAMP) && aegis_mfa_enabled());
t('switch on removes DISABLE.flag and says so', $sw['flag_removed'] === true && !is_file($flagFile));
t('a dry run that has its date keeps it', aegis_mfa_config(true)['enforce_after'] === 5000);
t('switch on holds the sessions that owe a code', $sw['sessions'] === ['held' => count($DUE), 'released' => 0]
    && on_hold('plain') && on_hold('fresh') && !on_hold('verified') && $sw['added'] === []);
t('and not those of an account whose days start over', !on_hold('late') && aegis_mfa_user_status('late') === 'pending');

$rootDate = function () use ($secFile): int { return (int)aegis_mfa_read_json($secFile)['users']['root']['grace_until']; };
$kept = (string)file_get_contents($secFile);
foreach (['switched off' => [false, false], 'held off by DISABLE.flag' => [true, true]] as $why => [$on, $flag]) {
    foreach (['is long over' => -30 * 86400, 'has an hour left' => 3600] as $left => $rest) {
        reset_files();
        guard(['enabled' => $on, 'enforce_after' => 5000, 'grace_period_days' => 2]);
        if ($flag) touch($flagFile);
        clearstatcache();
        aegis_mfa_write_json($secFile, ['users' => ['root' => ['status' => 'pending', 'grace_until' => time() + $rest]]]);
        seed();
        $sw = aegis_mfa_switch_on($list);
        t("switch on starts the days over when MFA was $why and the date $left", $sw['ok'] === true && abs($rootDate() - time() - 2 * 86400) <= 2
            && $sw['sessions']['held'] === 0 && !on_hold('plain'));
    }
}
foreach (['is over' => -60, 'has an hour left' => 3600] as $left => $rest) {
    $date = time() + $rest;
    aegis_mfa_write_json($secFile, ['users' => ['root' => ['status' => 'pending', 'grace_until' => $date]]]);
    aegis_mfa_switch_on($list);
    t("switch on with MFA already on leaves a date that $left", $rootDate() === $date);
}
file_put_contents($secFile, $kept);

wipe_sessions();
reset_files();
guard(['enabled' => false, 'enforce_after' => 0]);
$stamp = time();
$sw = aegis_mfa_switch_on();
$cfg = aegis_mfa_config(true);
t('a server that never had a dry run gets its 24 hours', $sw['ok'] === true && $sw['flag_removed'] === false
    && $cfg['enabled'] === true && abs($cfg['enforce_after'] - $stamp - 86400) <= 2 && !aegis_mfa_enforcing());
$sw = aegis_mfa_switch_on();
t('switch on again changes nothing', $sw['ok'] === true && aegis_mfa_config(true) === $cfg);

reset_files();
file_put_contents($cfgFile, '{"enabled": fal');
aegis_mfa_config(true);
touch($flagFile);
aegis_mfa_save_failed('');
$sw = aegis_mfa_switch_on();
clearstatcache();
t('switch on with a settings file it cannot write puts the login files back', $sw['ok'] === false && $sw['reason'] === ''
    && file_get_contents($AUTH) === file_get_contents("$FX/auth-request.vanilla.php") && file_get_contents($LOGIN) === $VANILLA && !is_file($STAMP));
t('and keeps DISABLE.flag and names the file', $sw['flag_removed'] === false && is_file($flagFile)
    && aegis_mfa_save_failed() === 'config.json' && file_get_contents($cfgFile) === '{"enabled": fal');
unlink($flagFile);
aegis_mfa_save_failed('');
guard(['enabled' => false]);

wipe_sessions();
@unlink($outside);
reset_files();

echo "\ninstall.test.php: {$pass} passed, {$fail} failed\n";
exit($fail === 0 ? 0 : 1);
