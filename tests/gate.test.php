<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/strict.php';

if (($argv[1] ?? '') === 'flashreads') {
    final class AmfaCountingFlash {
        public static int $hits = 0;
        public $context;
        private $h;
        private static function real(string $p): string {
            return $GLOBALS['argv'][2] . '/flash' . substr($p, strlen('amfacount://flash'));
        }
        public function url_stat(string $p, int $flags) { self::$hits++; return @stat(self::real($p)); }
        public function stream_open(string $p, string $mode): bool {
            self::$hits++;
            $this->h = @fopen(self::real($p), $mode);
            return $this->h !== false;
        }
        public function stream_read(int $n) { return fread($this->h, $n); }
        public function stream_eof(): bool { return feof($this->h); }
        public function stream_stat() { return fstat($this->h); }
        public function stream_close(): void { fclose($this->h); }
    }
    stream_wrapper_register('amfacount', 'AmfaCountingFlash');
    define('AEGIS_MFA_FLASH_DIR', 'amfacount://flash');
    define('AEGIS_MFA_STATE_DIR', $argv[2] . '/state');
    require __DIR__ . '/../source/include/AegisMfaGate.php';
    $_SERVER['REMOTE_ADDR'] = '203.0.113.50';
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $out = [];
    foreach (['plain' => [], 'verified' => ['aegis_mfa' => ['verified' => true, 'user' => 'root', 'at' => time()]]] as $k => $extra) {
        $_SESSION = ['unraid_login' => time(), 'unraid_user' => 'root'] + $extra;
        AmfaCountingFlash::$hits = 0;
        $out[$k] = [aegis_mfa_passed(), AmfaCountingFlash::$hits];
    }
    echo json_encode($out);
    exit(0);
}

if (($argv[1] ?? '') === 'page') {
    define('AEGIS_MFA_FLASH_DIR', $argv[2] . '/flash');
    define('AEGIS_MFA_STATE_DIR', $argv[2] . '/state');
    define('AEGIS_MFA_DYNAMIX_CFG', $argv[2] . '/none');
    ini_set('session.save_path', $argv[2]);
    ini_set('session.use_cookies', '0');
    ini_set('session.use_strict_mode', '0');
    ini_set('session.cache_limiter', '');
    require __DIR__ . '/../source/include/AegisMfaEnroll.php';
    [$_SERVER['REQUEST_METHOD'], $_GET, $_POST] = json_decode($argv[3], true);
    $_SERVER += ['REMOTE_ADDR' => '203.0.113.60', 'HTTP_SEC_FETCH_DEST' => 'document'];
    session_id('codepage');
    session_start();
    $_SESSION += ['unraid_login' => 1, 'unraid_user' => 'root'];
    $sent = [];
    ob_start();
    register_shutdown_function(function () {
        echo json_encode([$GLOBALS['sent'], (string)ob_get_clean()]);
    });
    require $argv[2] . '/page.php';
    exit(0);
}

$work = work_dir('gate');
define('AEGIS_MFA_FLASH_DIR', $work . '/flash');
define('AEGIS_MFA_STATE_DIR', $work . '/state');
define('AEGIS_MFA_NOTIFY_BIN', $work . '/notify');
define('AEGIS_MFA_SESSION_DIR', $work);
ini_set('session.save_path', $work);
ini_set('session.use_cookies', '0');
ini_set('session.cache_limiter', '');
ini_set('session.serialize_handler', 'php');

require __DIR__ . '/../source/include/AegisMfaGate.php';

$pass = 0; $fail = 0;
function t(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; return; }
    $fail++;
    echo "FAIL  $name\n";
}

function set_config(array $cfg): void {
    aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', $cfg);
    aegis_mfa_config(true);
}
function set_secrets(array $sec): void {
    aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', $sec);
}
function login_as(string $user): void {
    $_SESSION['unraid_login'] = time();
    $_SESSION['unraid_user']  = $user;
    unset($_SESSION['aegis_mfa'], $_SESSION['amfa_onhold'], $_SESSION['amfa_trusted']);

    $_SERVER['REQUEST_METHOD']       = 'GET';
    $_SERVER['HTTP_SEC_FETCH_DEST']  = 'document';
    unset($_SERVER['HTTP_ACCEPT'], $_POST);
    $_POST = [];
}
function logout(): void { $_SESSION = []; }

$REF_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
$REF_RAW    = '12345678901234567890';
function ref_code(int $offset = 0): string {
    global $REF_RAW;
    return aegis_totp_hotp($REF_RAW, intdiv(time(), 30) + $offset);
}

aegis_mfa_session_ensure();
$_SERVER['REMOTE_ADDR'] = '203.0.113.50';

set_config(['enabled' => false]);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
login_as('root');
t('disabled -> allow', aegis_mfa_passed() === true);

set_config(['enabled' => true, 'enforce_after' => 0]);
touch(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');
t('rescue flag -> allow', aegis_mfa_passed() === true);
unlink(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');

set_config(['enabled' => true, 'enforce_after' => 0]);
logout();
t('no session -> allow', aegis_mfa_passed() === true);

set_secrets(['users' => []]);
login_as('root');
t('status none -> allow', aegis_mfa_passed() === true);

set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() + 3600]]]);
login_as('root');
t('pending unnudged -> challenge', aegis_mfa_passed() === false);
aegis_mfa_mark_nudged('root');
t('pending nudged -> allow', aegis_mfa_passed() === true);

$_SESSION['unraid_user'] = 'lazaros';
set_secrets(['users' => [
    'root'    => ['status' => 'pending', 'grace_until' => time() + 3600],
    'lazaros' => ['status' => 'pending', 'grace_until' => time() + 3600],
]]);
t('pending nudge other user -> challenge', aegis_mfa_passed() === false);

set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() + 3600]]]);
login_as('root');
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'empty';
t('pending unnudged, xhr -> allow', aegis_mfa_passed() === true);
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'style';
t('pending unnudged, asset -> allow', aegis_mfa_passed() === true);
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'document';
t('pending unnudged, plain post -> allow', aegis_mfa_passed() === true);
$_POST['aegis_mfa_code'] = '123456';
t('pending unnudged, code post -> challenge', aegis_mfa_passed() === false);
$_POST = [];

login_as('root');
unset($_SERVER['HTTP_SEC_FETCH_DEST']);
$_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml';
t('pending unnudged, legacy html get -> challenge', aegis_mfa_passed() === false);
$_SERVER['HTTP_ACCEPT'] = 'application/json';
t('pending unnudged, legacy json get -> allow', aegis_mfa_passed() === true);
login_as('root');

set_config(['enabled' => true, 'enforce_after' => 0]);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
login_as('root');
t('enrolled unverified -> challenge', aegis_mfa_passed() === false);

$_SERVER['HTTP_SEC_FETCH_DEST'] = 'empty';
t('enrolled unverified, xhr -> challenge', aegis_mfa_passed() === false);
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'document';

set_config(['enabled' => true, 'enforce_after' => 0, 'trust_lan' => ['203.0.113.0/24']]);
login_as('root');
t('enrolled + LAN -> allow', aegis_mfa_passed() === true);
set_config(['enabled' => true, 'enforce_after' => 0]);

login_as('root');
aegis_mfa_mark_verified('root');
t('enrolled + verified -> allow', aegis_mfa_passed() === true);

$_SESSION['unraid_user'] = 'lazaros';
set_secrets(['users' => [
    'root'    => ['status' => 'enrolled', 'secret' => $REF_SECRET],
    'lazaros' => ['status' => 'enrolled', 'secret' => $REF_SECRET],
]]);
t('verified other user -> challenge', aegis_mfa_passed() === false);

set_config(['enabled' => true, 'enforce_after' => time() + 3600]);
login_as('root');
t('dry-run unnudged -> challenge', aegis_mfa_passed() === false);
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'empty';
t('dry-run unnudged, xhr -> allow', aegis_mfa_passed() === true);
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'document';
aegis_mfa_mark_nudged('root');
t('dry-run nudged -> allow', aegis_mfa_passed() === true);

set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() - 10]]]);
login_as('root');
t('dry-run locked unnudged -> challenge', aegis_mfa_passed() === false);
aegis_mfa_mark_nudged('root');
t('dry-run locked nudged -> allow', aegis_mfa_passed() === true);

set_config(['enabled' => true, 'enforce_after' => 0]);
set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() - 10]]]);
login_as('root');
t('grace expired -> challenge', aegis_mfa_passed() === false);
aegis_mfa_mark_nudged('root');
t('grace expired + nudge -> still challenge', aegis_mfa_passed() === false);
login_as('root');

$SETUP = '/plugins/aegis.mfa/include/setup.php';

login_as('root');
$_SERVER['REQUEST_URI'] = '/Dashboard';
t('locked, other url -> challenge', aegis_mfa_passed() === false);
$_SERVER['REQUEST_URI'] = $SETUP;
t('locked, setup url -> allow', aegis_mfa_passed() === true);
$_SERVER['REQUEST_URI'] = $SETUP . '?user=root&token=abc';
t('locked, setup url + query -> allow', aegis_mfa_passed() === true);

set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
login_as('root');
$_SERVER['REQUEST_URI'] = '/Main';
t('enrolled unverified, other url -> challenge', aegis_mfa_passed() === false);
$_SERVER['REQUEST_URI'] = $SETUP;
t('enrolled unverified, setup url -> allow', aegis_mfa_passed() === true);

$WEBAUTHN_PATHS = [
    '/plugins/aegis.mfa/include/webauthn.enroll.begin.php',
    '/plugins/aegis.mfa/include/webauthn.enroll.finish.php',
    '/plugins/aegis.mfa/include/webauthn.login.begin.php',
    '/plugins/aegis.mfa/include/webauthn.login.finish.php',
];
foreach ($WEBAUTHN_PATHS as $wp) {
    $_SERVER['REQUEST_URI'] = $wp;
    t("enrolled unverified, webauthn endpoint allowed: $wp", aegis_mfa_passed() === true);
}
foreach ([$WEBAUTHN_PATHS[0] . '.evil', $WEBAUTHN_PATHS[0] . 'x', '/x' . $WEBAUTHN_PATHS[0],
          '/plugins/aegis.mfa/include/webauthn.enroll.begin.phpx',
          '/plugins/aegis.mfa/webauthn.enroll.begin.php'] as $bad) {
    $_SERVER['REQUEST_URI'] = $bad;
    t("webauthn path trick gated: $bad", aegis_mfa_passed() === false);
}

foreach ([$SETUP . '.evil', $SETUP . '/x', '/x' . $SETUP,
          '/plugins/aegis.mfa/include/setup.phpx', '/plugins/aegis.mfa/setup.php', '/' . $SETUP] as $bad) {
    $_SERVER['REQUEST_URI'] = $bad;
    t("path trick gated: $bad", aegis_mfa_passed() === false);
}

set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() + 3600]]]);
login_as('root');
$_SERVER['REQUEST_URI'] = $SETUP;
t('pending unnudged, setup url -> allow', aegis_mfa_passed() === true);

unset($_SERVER['REQUEST_URI']);

set_config(['enabled' => true, 'enforce_after' => 0]);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
login_as('root');

$_SERVER['REQUEST_URI'] = '/Dashboard';
t('enrolled unverified, dashboard -> challenge', aegis_mfa_passed() === false);

foreach (['/Settings/AegisMfa', '/plugins/aegis.mfa/AegisMfa.page',
          '/Settings/AegisMfa?foo=1'] as $bad) {
    $_SERVER['REQUEST_URI'] = $bad;
    t("settings url gated: $bad", aegis_mfa_passed() === false);
}
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = ['amfa_action' => 'toggle', 'enabled' => '0'];
$_SERVER['REQUEST_URI'] = '/Settings/AegisMfa';
t('settings POST gated', aegis_mfa_passed() === false);
$_SERVER['REQUEST_METHOD'] = 'GET';
$_POST = [];

$_SERVER['REQUEST_URI'] = '/plugins/aegis.mfa/include/setup.php';
t('setup url still allowed', aegis_mfa_passed() === true);

foreach ($WEBAUTHN_PATHS as $wp) {
    $_SERVER['REQUEST_URI'] = $wp;
    t("enforcing, webauthn endpoint still allowed: $wp", aegis_mfa_passed() === true);
}

set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() + 3600]]]);
login_as('root');
$_SERVER['REQUEST_URI'] = '/Settings/AegisMfa';
t('pending unnudged, settings url -> nudge', aegis_mfa_passed() === false);
unset($_SERVER['REQUEST_URI']);

set_config(['enabled' => true, 'enforce_after' => 0]);
file_put_contents(AEGIS_MFA_FLASH_DIR . '/secrets.json', '{corrupt');
login_as('root');
t('corrupt secrets -> allow', aegis_mfa_passed() === true);

file_put_contents(AEGIS_MFA_FLASH_DIR . '/config.json', 'not json');
aegis_mfa_config(true);
login_as('root');
t('corrupt config -> allow', aegis_mfa_passed() === true);

set_config(['enabled' => true, 'enforce_after' => 0]);
set_secrets(['users' => ['root' => 'this-should-be-an-array']]);
login_as('root');
t('malformed user entry -> allow', aegis_mfa_passed() === true);

set_config(['enabled' => true, 'enforce_after' => 0,
    'lockout' => ['threshold' => 3, 'window_seconds' => 300, 'lock_seconds' => 600]]);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
login_as('root');
$_SERVER['REMOTE_ADDR'] = '203.0.113.60';

$res = aegis_mfa_verify_submission('root', ref_code(0));
t('verify correct code', ($res['ok'] ?? false) === true);
t('verify marks session', aegis_mfa_session_verified() === true);
t('verify reports app code', ($res['method'] ?? '') === 'app code');

t('gate passes after verify', aegis_mfa_passed() === true);

login_as('root');
$res = aegis_mfa_verify_submission('root', '000000');
t('verify wrong not ok', ($res['ok'] ?? true) === false);
t('verify wrong remaining', ($res['remaining'] ?? 0) === 2);

set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
login_as('root');
aegis_mfa_clear_failures('203.0.113.60');
$res = aegis_mfa_verify_submission('root', ref_code(-1));
t('verify prev-step code', ($res['ok'] ?? false) === true);

set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
login_as('root');
aegis_mfa_clear_failures('203.0.113.60');
$code = ref_code(0);
$r1 = aegis_mfa_verify_submission('root', $code);
t('replay first accepted', ($r1['ok'] ?? false) === true);

login_as('root');
$r2 = aegis_mfa_verify_submission('root', $code);
t('replay second rejected', ($r2['ok'] ?? true) === false);

list($bkPlain, $bkHashed) = aegis_mfa_generate_backup_codes(4);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET,
    'backup_codes' => $bkHashed, 'backup_codes_used' => []]]]);
login_as('root');
aegis_mfa_clear_failures('203.0.113.60');
$rb = aegis_mfa_verify_submission('root', $bkPlain[2]);
t('backup code accepted',      ($rb['ok'] ?? false) === true);
t('verify reports backup code', ($rb['method'] ?? '') === 'backup code');
t('backup count drops by one', aegis_mfa_backup_codes_remaining('root') === 3);

login_as('root');
$rb2 = aegis_mfa_verify_submission('root', $bkPlain[2]);
t('spent backup rejected',      ($rb2['ok'] ?? true) === false);
t('spent backup does not count', aegis_mfa_backup_codes_remaining('root') === 3);

login_as('root');
aegis_mfa_clear_failures('203.0.113.60');
$rt = aegis_mfa_verify_submission('root', ref_code(0));
t('app code leaves backups alone', ($rt['ok'] ?? false) === true
    && aegis_mfa_backup_codes_remaining('root') === 3);

set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
login_as('root');
$ip = '198.51.100.80';
$_SERVER['REMOTE_ADDR'] = $ip;
aegis_mfa_clear_failures($ip);
$a = aegis_mfa_verify_submission('root', '000000');
$b = aegis_mfa_verify_submission('root', '000000');
$c = aegis_mfa_verify_submission('root', '000000');
t('lock fail1 remaining 2', ($a['remaining'] ?? 0) === 2);
t('lock fail2 remaining 1', ($b['remaining'] ?? 0) === 1);
t('lock fail3 locked',      ($c['locked'] ?? false) === true);
t('lock retry_after > 0',   ($c['retry_after'] ?? 0) > 0);

$d = aegis_mfa_verify_submission('root', ref_code(0));
t('correct code while locked', ($d['locked'] ?? false) === true);

list($plain, $hashed) = aegis_mfa_generate_backup_codes(10);
t('backup gen count',   count($plain) === 10 && count($hashed) === 10);
t('backup gen format',  (bool)preg_match('/^[0-9a-f]{5}-[0-9a-f]{5}$/', $plain[0]));
t('backup gen hashed',  str_starts_with($hashed[0], '$2y$'));
t('backup gen unique',  count(array_unique($plain)) === 10);

t('shape dashed',       aegis_mfa_looks_like_backup_code('abcde-12345') === true);
t('shape nodash',       aegis_mfa_looks_like_backup_code('abcde12345') === true);
t('shape uppercase',    aegis_mfa_looks_like_backup_code('ABCDE-12345') === true);
t('shape totp not bkp', aegis_mfa_looks_like_backup_code('123456') === false);
t('shape too short',    aegis_mfa_looks_like_backup_code('abc-123') === false);
t('shape non-hex',      aegis_mfa_looks_like_backup_code('ghijk-lmnop') === false);

set_secrets(['users' => ['root' => [
    'status' => 'enrolled', 'secret' => $REF_SECRET,
    'backup_codes' => $hashed, 'backup_codes_used' => [],
]]]);
login_as('root');
$ip = '203.0.113.90';
$_SERVER['REMOTE_ADDR'] = $ip;
aegis_mfa_clear_failures($ip);
t('backup remaining 10', aegis_mfa_backup_codes_remaining('root') === 10);

$res = aegis_mfa_verify_submission('root', $plain[3]);
t('backup code accepted', ($res['ok'] ?? false) === true);
t('backup marks verified', aegis_mfa_session_verified() === true);
t('backup remaining 9',   aegis_mfa_backup_codes_remaining('root') === 9);

login_as('root');
$res = aegis_mfa_verify_submission('root', $plain[3]);
t('backup no reuse', ($res['ok'] ?? true) === false);

login_as('root');
aegis_mfa_clear_failures($ip);
$res = aegis_mfa_verify_submission('root', $plain[7]);
t('backup other code works', ($res['ok'] ?? false) === true);
t('backup remaining 8',      aegis_mfa_backup_codes_remaining('root') === 8);

login_as('root');
aegis_mfa_clear_failures($ip);
$res = aegis_mfa_verify_submission('root', 'fffff-fffff');
t('backup wrong code fails', ($res['ok'] ?? true) === false);

aegis_mfa_clear_failures('192.0.2.200');
set_config(['enabled' => true, 'enforce_after' => 0,
    'lockout' => ['threshold' => 1, 'window_seconds' => 300, 'lock_seconds' => 600]]);
aegis_mfa_record_failure('192.0.2.200', 'root', 1000);
t('lock_remaining positive', aegis_mfa_lock_remaining('192.0.2.200', 1000) === 600);
t('lock_remaining decays',   aegis_mfa_lock_remaining('192.0.2.200', 1300) === 300);
t('lock_remaining zero past', aegis_mfa_lock_remaining('192.0.2.200', 2000) === 0);
t('lock_remaining unknown ip', aegis_mfa_lock_remaining('192.0.2.222', 1000) === 0);

@unlink(aegis_mfa_lockout_path());
$NLOG = $work . '/notify.log';
$nlog = function () use ($NLOG) { return @file($NLOG, FILE_IGNORE_NEW_LINES) ?: []; };
file_put_contents(AEGIS_MFA_NOTIFY_BIN, "#!/bin/sh\necho \"\$@\" >> " . escapeshellarg($NLOG) . "\n");
chmod(AEGIS_MFA_NOTIFY_BIN, 0755);
set_config(['enabled' => true, 'enforce_after' => 0,
    'lockout' => ['threshold' => 3, 'window_seconds' => 300, 'lock_seconds' => 600, 'account_threshold' => 4]]);
set_secrets(['users' => [
    'root'  => ['status' => 'enrolled', 'secret' => $REF_SECRET],
    'media' => ['status' => 'enrolled', 'secret' => $REF_SECRET],
]]);
login_as('root');
$seen = [];
foreach (['198.51.100.1', '198.51.100.1', '198.51.100.2', '198.51.100.2'] as $addr) {
    $_SERVER['REMOTE_ADDR'] = $addr;
    $seen[] = aegis_mfa_verify_submission('root', '000000', 5000);
}
t('account: wrong codes add up across addresses', array_column($seen, 'remaining') === [2, 1, 1]
    && ($seen[3]['locked'] ?? false) === true && ($seen[3]['retry_after'] ?? 0) === 600);
t('account: no address is locked', !aegis_mfa_is_locked('198.51.100.1', 5000) && !aegis_mfa_is_locked('198.51.100.2', 5000));
$_SERVER['REMOTE_ADDR'] = '198.51.100.3';
$r = aegis_mfa_verify_submission('root', ref_code(0), 5001);
t('account: a correct code from a new address is refused', ($r['ok'] ?? true) === false
    && ($r['locked'] ?? false) === true && ($r['retry_after'] ?? 0) === 599 && !aegis_mfa_session_verified());
$r = aegis_mfa_verify_passkey_assertion('root', ['id' => 'nope'], 5002);
t('account: a passkey attempt is not turned away as locked', ($r['locked'] ?? false) === false && ($r['remaining'] ?? 0) === 2);
t('account: a failed passkey is not counted as a code',
    aegis_mfa_read_json(aegis_mfa_lockout_path())['accounts']['root']['count'] === 4);
login_as('media');
$_SERVER['REMOTE_ADDR'] = '198.51.100.3';
$r = aegis_mfa_verify_submission('media', ref_code(0), 5003);
t('account: another account signs in from the same address', ($r['ok'] ?? false) === true);
login_as('root');
$_SERVER['REMOTE_ADDR'] = '198.51.100.4';
$r = aegis_mfa_verify_submission('root', '000000', 5600);
t('account: counting starts again once the lock ran out', ($r['remaining'] ?? 0) === 2
    && aegis_mfa_read_json(aegis_mfa_lockout_path())['accounts']['root']['count'] === 1);
$r = aegis_mfa_verify_submission('root', ref_code(0), 5601);
t('account: a correct code passes again', ($r['ok'] ?? false) === true && aegis_mfa_session_verified());

t('account: the lock sent one notice', count($nlog()) === 1
    && strpos($nlog()[0], '-s Aegis MFA locked the sign-in codes for root -d 4 wrong codes in 10 minutes, counted across all addresses. ') !== false
    && substr($nlog()[0], -9) === ' -i alert');
foreach ([5, 6, 7] as $i) {
    $_SERVER['REMOTE_ADDR'] = "198.51.100.$i";
    aegis_mfa_verify_submission('root', '000000', 5602);
}
t('account: locked again the same day, no second notice', aegis_mfa_lock_remaining('', 5602, 'root') === 600 && count($nlog()) === 1);
foreach ([11, 12, 13, 14] as $i) {
    $_SERVER['REMOTE_ADDR'] = "198.51.100.$i";
    $r = aegis_mfa_verify_submission('root', '000000', 5000 + 86400);
}
t('account: a lock on another day sends a notice again', ($r['locked'] ?? false) === true && count($nlog()) === 2);
chmod(AEGIS_MFA_NOTIFY_BIN, 0644);
foreach ([21, 22, 23, 24] as $i) {
    $_SERVER['REMOTE_ADDR'] = "198.51.100.$i";
    $r = aegis_mfa_verify_submission('root', '000000', 5000 + 2 * 86400);
}
t('account: without the notify script the lock still holds', ($r['locked'] ?? false) === true && ($r['retry_after'] ?? 0) === 600
    && count($nlog()) === 2);
chmod(AEGIS_MFA_NOTIFY_BIN, 0755);

@unlink(aegis_mfa_lockout_path());
set_config(['enabled' => true, 'enforce_after' => 0,
    'lockout' => ['threshold' => 3, 'window_seconds' => 300, 'lock_seconds' => 600, 'account_threshold' => 0]]);
login_as('root');
$seen = [];
for ($i = 1; $i <= 8; $i++) {
    $_SERVER['REMOTE_ADDR'] = "198.51.100.$i";
    $seen[] = aegis_mfa_verify_submission('root', '000000', 7000)['remaining'] ?? -1;
}
t('account: limit switched off, addresses only', array_unique($seen) === [2]
    && !isset(aegis_mfa_read_json(aegis_mfa_lockout_path())['accounts']));
@unlink(aegis_mfa_lockout_path());

$_SERVER['REMOTE_ADDR'] = '203.0.113.7';
set_config(['enabled' => true, 'enforce_after' => 0, 'trust_lan' => ['10.0.0.0/24'], 'trusted_proxies' => ['203.0.113.7']]);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
$_SERVER['HTTP_X_FORWARDED_FOR'] = '10.0.0.5, 198.51.100.9';
login_as('root');
t('proxy: a claimed trusted address -> challenge', aegis_mfa_passed() === false);
for ($i = 0; $i < 5; $i++) aegis_mfa_verify_submission('root', '000000');
t('proxy: the lock lands on the real client', aegis_mfa_is_locked('198.51.100.9') && !aegis_mfa_is_locked('10.0.0.5')
    && !aegis_mfa_is_locked('203.0.113.7'));
aegis_mfa_clear_failures('198.51.100.9');
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.9, 10.0.0.5';
login_as('root');
t('proxy: a trusted address the proxy saw -> allow', aegis_mfa_passed() === true);
unset($_SERVER['HTTP_X_FORWARDED_FOR']);

$_SERVER['REMOTE_ADDR'] = '10.0.0.2';
set_config(['enabled' => true, 'enforce_after' => 0, 'trust_lan' => ['10.0.0.0/24']]);
login_as('root');
t('proxy inside a trusted network, not listed -> everyone passes', aegis_mfa_passed() === true);
set_config(['enabled' => true, 'enforce_after' => 0, 'trust_lan' => ['10.0.0.0/24'], 'trusted_proxies' => ['10.0.0.2']]);
login_as('root');
t('the same proxy once listed, no header -> challenge', aegis_mfa_passed() === false
    && aegis_mfa_factor_state('root') === 'due');
$_SERVER['HTTP_X_FORWARDED_FOR'] = 'not-an-address';
t('the same proxy, junk in the header -> challenge', aegis_mfa_passed() === false);
$_SERVER['HTTP_X_FORWARDED_FOR'] = '10.0.0.5';
login_as('root');
t('the same proxy, a trusted client behind it -> allow', aegis_mfa_passed() === true);
unset($_SERVER['HTTP_X_FORWARDED_FOR']);
$_SERVER['REMOTE_ADDR'] = '203.0.113.7';

$STAMP = AEGIS_MFA_STATE_DIR . '/hold.ready';
$HOLD  = aegis_mfa_hold_key();
function held(): bool {
    global $HOLD;
    return !isset($_SESSION['unraid_user']) && ($_SESSION[$HOLD] ?? '') === 'root'
        && strpos(session_encode(), 'unraid_user') === false;
}
function free(): bool {
    global $HOLD;
    return ($_SESSION['unraid_user'] ?? '') === 'root' && !isset($_SESSION[$HOLD]);
}

$_SERVER['REMOTE_ADDR'] = '203.0.113.70';
unset($_SERVER['REQUEST_URI']);
set_config(['enabled' => true, 'enforce_after' => 0]);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);

t('hold key as long as the user key', strlen($HOLD) === strlen('unraid_user'));
t('hold key is not the user key',     strpos($HOLD, 'unraid_user') === false);

@unlink($STAMP);
login_as('root');
t('hooks not ready -> challenge',     aegis_mfa_passed() === false);
t('hooks not ready -> user kept',     free());

@mkdir(AEGIS_MFA_STATE_DIR, 0700, true);
touch($STAMP);
login_as('root');
t('due -> challenge',                 aegis_mfa_passed() === false);
t('due -> user taken out',            held());
t('due -> login marker kept',         !empty($_SESSION['unraid_login']));
t('held user still known',            aegis_mfa_current_user() === 'root');
t('held session still counts',        aegis_mfa_has_unraid_session() === true);
t('held again -> challenge',          aegis_mfa_passed() === false);
t('held again -> still held',         held());

$_SERVER['HTTP_SEC_FETCH_DEST'] = 'empty';
t('held, xhr -> challenge',           aegis_mfa_passed() === false && held());
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'document';

$_SERVER['REQUEST_URI'] = $SETUP;
t('held, setup url -> allow',         aegis_mfa_passed() === true);
t('held, setup url -> still held',    held());
foreach ($WEBAUTHN_PATHS as $wp) {
    $_SERVER['REQUEST_URI'] = $wp;
    t("held, webauthn endpoint allowed and held: $wp", aegis_mfa_passed() === true && held());
}
unset($_SERVER['REQUEST_URI']);

$sid = session_id();
session_write_close();
$raw = (string)file_get_contents("$work/sess_$sid");
t('held file has no user key',        strpos($raw, 'unraid_user') === false);
t('held file keeps login marker',     strpos($raw, 'unraid_login') !== false);
t('held file keeps the user',         strpos($raw, $HOLD . '|s:4:"root";') !== false);
session_start();
t('held session reloads',             held() && aegis_mfa_current_user() === 'root');

aegis_mfa_clear_failures('203.0.113.70');
$res = aegis_mfa_verify_submission('root', '000000');
t('wrong code keeps the hold',        ($res['ok'] ?? true) === false && held());
aegis_mfa_clear_failures('203.0.113.70');
$res = aegis_mfa_verify_submission('root', ref_code(0));
t('code releases the hold',           ($res['ok'] ?? false) === true && free());
t('released -> allow',                aegis_mfa_passed() === true && free());
$sid = session_id();
session_write_close();
t('released file has the user key',   strpos((string)file_get_contents("$work/sess_$sid"), 'unraid_user|s:4:"root";') !== false);
session_start();

list($hbPlain, $hbHashed) = aegis_mfa_generate_backup_codes(2);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET,
    'backup_codes' => $hbHashed, 'backup_codes_used' => []]]]);
login_as('root');
aegis_mfa_passed();
t('held before backup code',          held());
aegis_mfa_clear_failures('203.0.113.70');
$res = aegis_mfa_verify_submission('root', $hbPlain[0]);
t('backup code releases the hold',    ($res['ok'] ?? false) === true && free());

set_secrets(['users' => [
    'root'    => ['status' => 'enrolled', 'secret' => $REF_SECRET],
    'lazaros' => ['status' => 'enrolled', 'secret' => $REF_SECRET],
]]);
login_as('root');
aegis_mfa_passed();
aegis_mfa_mark_verified('lazaros');
t('verifying another user keeps the hold', held() && aegis_mfa_passed() === false);
aegis_mfa_mark_verified('root');
t('mark verified releases the hold',  free() && aegis_mfa_passed() === true);

login_as('root');
aegis_mfa_passed();
$_SESSION['unraid_user'] = 'lazaros';
t('new login over a held session -> challenge', aegis_mfa_passed() === false);
t('new login over a held session -> held as the new user',
    !isset($_SESSION['unraid_user']) && ($_SESSION[$HOLD] ?? '') === 'lazaros');
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);

login_as('root');
aegis_mfa_passed();
t('held before trust',                held());
set_config(['enabled' => true, 'enforce_after' => 0, 'trust_lan' => ['203.0.113.0/24']]);
t('trusted address -> allow',         aegis_mfa_passed() === true);
t('trusted address -> released',      free());
t('trusted address remembered',       ($_SESSION[aegis_mfa_trust_key()] ?? '') === '203.0.113.70');
$_SERVER['REMOTE_ADDR'] = '198.51.100.9';
t('same session elsewhere -> challenge', aegis_mfa_passed() === false && held());
t('trust forgotten elsewhere',        !isset($_SESSION[aegis_mfa_trust_key()]));
$_SERVER['REMOTE_ADDR'] = '203.0.113.70';
t('back on the trusted address -> allow', aegis_mfa_passed() === true && free());
set_config(['enabled' => true, 'enforce_after' => 0]);
t('trust removed -> challenge',       aegis_mfa_passed() === false && held());
t('trust removed -> mark gone',       !isset($_SESSION[aegis_mfa_trust_key()]));

set_config(['enabled' => true, 'enforce_after' => time() + 3600]);
t('dry-run -> nudge, not held',       aegis_mfa_passed() === false && free());
aegis_mfa_mark_nudged('root');
t('dry-run nudged -> allow, not held', aegis_mfa_passed() === true && free());

set_config(['enabled' => true, 'enforce_after' => 0]);
set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() + 3600]]]);
login_as('root');
t('pending in grace -> nudge, not held', aegis_mfa_passed() === false && free());

set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() - 10]]]);
login_as('root');
t('grace expired -> held',            aegis_mfa_passed() === false && held());
$_SERVER['REQUEST_URI'] = $SETUP;
t('grace expired, wizard reachable while held', aegis_mfa_passed() === true && held());
unset($_SERVER['REQUEST_URI']);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
aegis_mfa_mark_verified('root');
t('enrolment done -> released',       free() && aegis_mfa_passed() === true);

login_as('root');
aegis_mfa_passed();
set_config(['enabled' => false]);
t('disabled -> allow and released',   aegis_mfa_passed() === true && free());

set_config(['enabled' => true, 'enforce_after' => 0]);
login_as('root');
aegis_mfa_passed();
touch(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');
t('rescue flag -> allow and released', aegis_mfa_passed() === true && free());
unlink(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');

login_as('root');
aegis_mfa_passed();
set_secrets(['users' => []]);
t('account dropped -> allow and released', aegis_mfa_passed() === true && free());
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);

login_as('root');
aegis_mfa_passed();
unlink($STAMP);
t('hooks no longer ready -> challenge, released', aegis_mfa_passed() === false && free());
touch($STAMP);

login_as('root');
aegis_mfa_passed();
ini_set('error_log', "$work/php.log");
$_SERVER['REMOTE_ADDR'] = ['203.0.113.70'];
t('gate error -> allow',              aegis_mfa_passed() === true);
t('gate error -> released',           free());
$_SERVER['REMOTE_ADDR'] = '203.0.113.70';
aegis_mfa_passed();
$_SERVER['REMOTE_ADDR'] = ['203.0.113.70'];
aegis_mfa_hold_session();
t('login hook error -> released',     free());
$_SERVER['REMOTE_ADDR'] = '203.0.113.70';
ini_restore('error_log');
@unlink("$work/php.log");

login_as('root');
aegis_mfa_hold_session();
t('login hook holds a due session',   held());
login_as('root');
unlink($STAMP);
aegis_mfa_hold_session();
t('login hook waits for the hooks',   free());
touch($STAMP);
set_config(['enabled' => true, 'enforce_after' => 0, 'trust_lan' => ['203.0.113.70']]);
login_as('root');
aegis_mfa_hold_session();
t('login hook leaves a trusted address', free() && ($_SESSION[aegis_mfa_trust_key()] ?? '') === '203.0.113.70');
set_config(['enabled' => true, 'enforce_after' => 0]);
logout();
aegis_mfa_hold_session();
t('login hook without a login does nothing', $_SESSION === []);

$_SESSION = [$HOLD => 'root'];
t('hold without a login is no user',  aegis_mfa_current_user() === '' && aegis_mfa_passed() === true);
$_SESSION = ['unraid_login' => time(), $HOLD => ['root']];
t('malformed hold is no user',        aegis_mfa_current_user() === '');

$_SESSION = ['unraid_login' => time(), $HOLD => 'root',
    'aegis_mfa' => ['verified' => true, 'user' => 'root', 'at' => time()]];
t('verified but held -> allow and released', aegis_mfa_passed() === true && free());

login_as('root');
aegis_mfa_passed();
$_SESSION['note']             = 'x unraid_user y';
$_SESSION['unraid_user_copy'] = 1;
$_SESSION['aegis_mfa_enroll'] = ['passkey_cred' => ['id' => 'AAunraid_userBB']];
$_SESSION['harmless']         = ['unraid', '_user'];
aegis_mfa_hold_seal();
t('seal drops a value naming the user key',  !isset($_SESSION['note']));
t('seal drops a key naming the user key',    !isset($_SESSION['unraid_user_copy']));
t('seal drops nested client data',           !isset($_SESSION['aegis_mfa_enroll']));
t('seal keeps unrelated data',               ($_SESSION['harmless'] ?? null) === ['unraid', '_user']);
t('sealed session still held',               held() && !empty($_SESSION['unraid_login']));

login_as('root');
$_SESSION['note'] = 'x unraid_user y';
aegis_mfa_hold_seal();
t('seal leaves a free session alone',        free() && ($_SESSION['note'] ?? '') === 'x unraid_user y');
unset($_SESSION['note']);

login_as('root');
aegis_mfa_hold_apply('my_unraid_user');
t('no hold for a name the swap cannot hide', free());
logout();
aegis_mfa_hold_apply('root');
t('no hold without a login',                 $_SESSION === []);

set_config(['enabled' => true, 'enforce_after' => 1]);
set_secrets(['users' => ['root' => ['status' => 'enrolled', 'secret' => $REF_SECRET]]]);
$reads = json_decode((string)shell_exec(PHP_BINARY . ' ' . escapeshellarg(__FILE__) . ' flashreads ' . escapeshellarg($work)), true);
t('gate reads the flash for a session without a code', ($reads['plain'][0] ?? null) === false && ($reads['plain'][1] ?? 0) > 0);
t('gate reads nothing on the flash for a verified session', ($reads['verified'] ?? null) === [true, 0]);

$src = dirname(__DIR__) . '/source';
$page = function (string $file) use ($work, $src): void {
    file_put_contents($work . '/page.php', '<?php namespace amfapage; function header(string $h): void { $GLOBALS["sent"][] = $h; } ?>'
        . str_replace('/usr/local/emhttp/plugins/aegis.mfa', $src, (string)file_get_contents($src . $file)));
};
$page('/challenge.view.php');
@unlink(aegis_mfa_lockout_path());
$ask = function (string $method, array $get = [], array $post = []) use ($work): array {
    [$sent, $html] = json_decode((string)shell_exec(PHP_BINARY . ' ' . escapeshellarg(__FILE__) . ' page ' . escapeshellarg($work)
        . ' ' . escapeshellarg((string)json_encode([$method, $get, $post]))), true) ?: [['no answer'], ''];
    preg_match('/name="aegis_mfa_csrf" value="(\w+)"/', $html, $tok);
    preg_match('/<p class="amfa-error">\s*(.*?)\s*<span/s', $html, $err);
    return [$sent, $err[1] ?? '', $tok[1] ?? '', $html];
};
$tries = function (): int {
    return (int)(aegis_mfa_read_json(aegis_mfa_lockout_path())['failures']['203.0.113.60']['count'] ?? 0);
};
[$sent, $err, $tok] = $ask('GET');
t('code page opens without a message', $sent === [] && $err === '' && strlen($tok) === 64);
[$sent, $err, , $html] = $ask('POST', [], ['aegis_mfa_csrf' => $tok, 'aegis_mfa_code' => '000000']);
t('a wrong code is answered with a redirect, not with a page', $sent === ['Location: /login'] && $html === '' && $tries() === 1);
[$sent, $err] = $ask('GET');
t('the page after it carries the message', $sent === [] && $err === 'Invalid code, 4 attempts remaining.');
t('a reload shows the page without it and counts nothing', array_slice($ask('GET'), 0, 2) === [[], ''] && $tries() === 1);
t('the same on the page for backup codes', $ask('POST', ['aegis_mfa_backup' => '1'], ['aegis_mfa_csrf' => $tok, 'aegis_mfa_code' => 'aaaaa-bbbbb'])[0]
    === ['Location: /login?aegis_mfa_backup=1'] && $ask('GET', ['aegis_mfa_backup' => '1'])[1] === 'Invalid code, 3 attempts remaining.');
t('a form that went stale is a redirect too, and no try', $ask('POST', [], ['aegis_mfa_csrf' => 'x', 'aegis_mfa_code' => '000000'])[0] === ['Location: /login']
    && $ask('GET')[1] === 'Session expired, please try again.' && $tries() === 2);
for ($i = 3; $i <= 5; $i++) $ask('POST', [], ['aegis_mfa_csrf' => $tok, 'aegis_mfa_code' => '000000']);
[$sent, $err, , $html] = $ask('GET');
t('the code that locks leads to the lock', $tries() === 5 && strpos($err, 'Too many attempts. Try again in') === 0
    && count($sent) === 1 && preg_match('#^Refresh: \d+; url=/login$#', $sent[0]) === 1 && strpos($html, 'autofocus disabled') !== false);
@unlink(aegis_mfa_lockout_path());
t('no message is left behind by the lock', $ask('GET')[1] === '');
$code = aegis_totp_hotp(aegis_totp_b32decode($REF_SECRET), intdiv(time(), 30));
t('the right code leads to the start page', $ask('POST', [], ['aegis_mfa_csrf' => $tok, 'aegis_mfa_code' => $code])[0] === ['Location: /Dashboard']);

require_once $src . '/include/AegisMfaEnroll.php';
$page('/include/setup.php');
foreach (['two days' => [172800, 172800], 'ten minutes' => [600, 3600]] as $left => [$was, $want]) {
    set_secrets(['users' => ['root' => ['status' => 'pending', 'grace_until' => time() + $was]]]);
    $link = aegis_mfa_create_bypass_token('root');
    [$sent, , , $html] = $ask('GET', ['user' => 'root', 'token' => $link]);
    $rec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json')['users']['root'];
    t("a setup link opens the wizard, with $left left", $sent === [] && strpos($html, 'name="aegis_action"') !== false && !isset($rec['bypass_hash'])
        && abs($rec['grace_until'] - time() - $want) < 30);
}

echo "\ngate.test.php: {$pass} passed, {$fail} failed\n";
exit($fail === 0 ? 0 : 1);
