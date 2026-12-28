<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/strict.php';

$work = work_dir('enroll');
@mkdir($work . '/flash', 0700, true);
define('AEGIS_MFA_FLASH_DIR', $work . '/flash');
define('AEGIS_MFA_STATE_DIR', $work . '/state');
define('AEGIS_MFA_NOTIFY_BIN', $work . '/notify');
define('AEGIS_MFA_SESSION_DIR', $work . '/sessions');
define('AEGIS_MFA_DYNAMIX_CFG', $work . '/dynamix.cfg');
define('AEGIS_MFA_DYNAMIX_DEFAULT', $work . '/default.cfg');
@mkdir(AEGIS_MFA_SESSION_DIR, 0700, true);
ini_set('session.save_path', AEGIS_MFA_SESSION_DIR);

require __DIR__ . '/../source/include/AegisMfaEnroll.php';
require __DIR__ . '/../source/include/AegisMfaAdmin.php';

$pass = 0; $fail = 0;
function t(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; return; }
    $fail++;
    echo "FAIL  $name\n";
}

aegis_mfa_session_ensure();
$REF_RAW = '12345678901234567890';
function code_for(string $b32secret, int $offset = 0): string {

    $raw = aegis_totp_b32decode($b32secret);
    return aegis_totp_hotp($raw, intdiv(time(), 30) + $offset);
}

$tok = aegis_mfa_csrf_token();
t('csrf token length', strlen($tok) === 64);
t('csrf token stable', aegis_mfa_csrf_token() === $tok);
t('csrf check valid', aegis_mfa_csrf_check($tok) === true);
t('csrf check wrong', aegis_mfa_csrf_check('deadbeef') === false);
t('csrf check empty', aegis_mfa_csrf_check('') === false);

function fake_session(string $id, string $raw): string {
    $p = AEGIS_MFA_SESSION_DIR . '/sess_' . $id;
    file_put_contents($p, $raw);
    return $p;
}
$OWN = AEGIS_MFA_SESSION_DIR . '/sess_' . session_id();
$ROOT_IN = 'unraid_login|i:1;unraid_user|s:4:"root";aegis_mfa|a:3:{s:8:"verified";b:1;s:4:"user";s:4:"root";s:2:"at";i:5;}';
$sessOther = fake_session('other', $ROOT_IN);
$sessHeld  = fake_session('held', 'unraid_login|i:1;amfa_onhold|s:4:"root";');
$sessAlice = fake_session('alice', 'unraid_login|i:1;unraid_user|s:5:"alice";');
file_put_contents($OWN, $ROOT_IN);

$enr = aegis_mfa_begin_enrollment('root', 'Aegis MFA', 'raptor1');
t('begin returns secret', isset($enr['secret']) && preg_match('/^[A-Z2-7]{32}$/', $enr['secret']));
t('begin returns uri',    str_starts_with($enr['uri'], 'otpauth://totp/Aegis%20MFA:root%40raptor1?'));
t('begin uri has secret', strpos($enr['uri'], 'secret=' . $enr['secret']) !== false);
t('begin 10 backup codes', count($enr['backup_codes']) === 10);
t('begin state held',      aegis_mfa_enroll_state()['user'] === 'root');
t('begin secret not on disk', aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json') === null);
t('begin flag unset',      aegis_mfa_enroll_state()['totp_ok'] === false);

$res = aegis_mfa_commit_enrollment($enr['backup_codes'][0]);
t('commit before verify refused',  ($res['ok'] ?? true) === false);
t('commit before verify reason',   ($res['reason'] ?? '') === 'totp_not_verified');
t('commit before verify no write', aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json') === null);
t('commit before verify keeps state', aegis_mfa_enroll_state() !== null);

$secret = $enr['secret'];
t('enroll verify correct', aegis_mfa_verify_enrollment_totp(code_for($secret)) === true);
t('enroll verify wrong',   aegis_mfa_verify_enrollment_totp('000000') === false);
$stepWas = intdiv(time(), 30) - 1;
t('enroll verify window',  aegis_mfa_verify_enrollment_totp(code_for($secret, -1)) === true);

$res = aegis_mfa_commit_enrollment('fffff-fffff');
t('commit bad backup fails', ($res['ok'] ?? true) === false);
t('commit bad reason',       ($res['reason'] ?? '') === 'bad_backup_confirm');
t('commit bad no write',     aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json') === null);
t('commit bad keeps state',  aegis_mfa_enroll_state() !== null);
t('a refused enrolment signs nobody out', is_file($sessOther) && is_file($sessHeld));

$confirm = $enr['backup_codes'][2];
$res = aegis_mfa_commit_enrollment($confirm);
t('commit ok', ($res['ok'] ?? false) === true);
t('commit clears session', aegis_mfa_enroll_state() === null);
clearstatcache();
t('enrolment signs the account out of other browsers', !is_file($sessOther) && !is_file($sessHeld));
t('enrolment keeps this browser and other accounts', is_file($OWN) && is_file($sessAlice));

$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('committed status enrolled', $sec['users']['root']['status'] === 'enrolled');
t('committed secret matches',  $sec['users']['root']['secret'] === $secret);
t('committed 10 hashed codes', count($sec['users']['root']['backup_codes']) === 10);
t('committed confirm consumed', $sec['users']['root']['backup_codes_used'] === [2]);
t('committed codes hashed',     str_starts_with($sec['users']['root']['backup_codes'][0], '$2y$'));
t('committed the step of the last code that verified', $sec['users']['root']['last_step'] === $stepWas);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'enforce_after' => 0, 'lockout' => ['threshold' => 5, 'window_seconds' => 300, 'lock_seconds' => 600]]);
aegis_mfa_config(true);
$_SESSION['unraid_login'] = time();
$_SESSION['unraid_user']  = 'root';
$_SERVER['REMOTE_ADDR']   = '203.0.113.5';
unset($_SESSION['aegis_mfa']);
$v = aegis_mfa_verify_submission('root', code_for($secret));
t('enrolled secret verifies via gate', ($v['ok'] ?? false) === true);

unset($_SESSION['aegis_mfa']);
aegis_mfa_clear_failures('203.0.113.5');
$vb = aegis_mfa_verify_submission('root', $confirm);
t('consumed backup code rejected', ($vb['ok'] ?? true) === false);

unset($_SESSION['aegis_mfa']);
aegis_mfa_clear_failures('203.0.113.5');
$vb2 = aegis_mfa_verify_submission('root', $enr['backup_codes'][5]);
t('other backup code accepted', ($vb2['ok'] ?? false) === true);

t('backup code as typed: spaces, dash and capitals go', aegis_mfa_backup_code_norm(" AbCdE-12345\n") === 'abcde12345'
    && aegis_mfa_backup_code_norm('abc de 123-45') === 'abcde12345' && aegis_mfa_backup_code_norm(" \t") === '');
$_SESSION['unraid_user'] = 'replay';
$en2 = aegis_mfa_begin_enrollment('replay', 'Aegis MFA', 'raptor1');
$stepNow = intdiv(time(), 30);
aegis_mfa_verify_enrollment_totp(code_for($en2['secret']));
$typed = ' ' . str_replace('-', ' - ', strtoupper($en2['backup_codes'][1])) . " \n";
t('commit takes a backup code with spaces around it', (aegis_mfa_commit_enrollment($typed)['ok'] ?? false) === true);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('and spends the right one', ($sec['users']['replay']['backup_codes_used'] ?? null) === [1]);
t('the enrolment stores the step of its code', ($sec['users']['replay']['last_step'] ?? null) === $stepNow);
unset($_SESSION['aegis_mfa']);
$v = aegis_mfa_verify_submission('replay', code_for($en2['secret']));
t('the code of the enrolment is refused at the gate', ($v['ok'] ?? true) === false);
aegis_mfa_clear_failures('203.0.113.5');
aegis_mfa_unlock_account('replay');
$v = aegis_mfa_verify_submission('replay', code_for($en2['secret'], 1));
t('the next code is accepted', ($v['ok'] ?? false) === true);
unset($_SESSION['aegis_mfa']);
aegis_mfa_clear_failures('203.0.113.5');
$v = aegis_mfa_verify_submission('replay', ' ' . $en2['backup_codes'][4] . ' ');
t('the gate takes a backup code with spaces around it', ($v['ok'] ?? false) === true);
aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', function ($s) { unset($s['users']['replay']); return $s; });
unset($_SESSION['aegis_mfa']);
$_SESSION['unraid_user'] = 'root';

aegis_mfa_begin_enrollment('lazaros');
t('cancel target present', aegis_mfa_enroll_state() !== null);
aegis_mfa_cancel_enrollment();
t('cancel clears state', aegis_mfa_enroll_state() === null);

aegis_mfa_begin_enrollment('lazaros');
aegis_mfa_verify_enrollment_totp(code_for(aegis_mfa_enroll_state()['secret']));
t('verify sets flag',    aegis_mfa_enroll_state()['totp_ok'] === true);
aegis_mfa_begin_enrollment('lazaros');
t('re-begin clears flag', aegis_mfa_enroll_state()['totp_ok'] === false);
aegis_mfa_cancel_enrollment();

$secWas = file_get_contents(AEGIS_MFA_FLASH_DIR . '/secrets.json');
aegis_mfa_save_failed('');
t('bypass refuses an account that is not on the list', aegis_mfa_create_bypass_token('newuser', 3600) === null
    && file_get_contents(AEGIS_MFA_FLASH_DIR . '/secrets.json') === $secWas && aegis_mfa_save_failed() === '');
aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', function ($s) { $s['users']['newuser'] = ['status' => 'pending']; return $s; });
t('no link is waiting before one is made', aegis_mfa_bypass_hash('newuser') === '' && aegis_mfa_bypass_hash('ghost') === '');
$token = aegis_mfa_create_bypass_token('newuser', 3600);
t('bypass returns token', is_string($token) && strlen($token) === 48);
t('a link that was made is waiting, for its account only', str_starts_with(aegis_mfa_bypass_hash('newuser'), '$2y$') && aegis_mfa_bypass_hash('root') === '');
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('bypass leaves the account pending', $sec['users']['newuser']['status'] === 'pending');
t('bypass hash stored',          str_starts_with($sec['users']['newuser']['bypass_hash'], '$2y$'));

t('bypass wrong token',   aegis_mfa_consume_bypass_token('newuser', 'wrong') === false);
t('bypass unknown user',  aegis_mfa_consume_bypass_token('ghost', $token) === false);
t('bypass correct token', aegis_mfa_consume_bypass_token('newuser', $token) === true);

t('bypass single use',    aegis_mfa_consume_bypass_token('newuser', $token) === false);
t('a used link is no longer waiting', aegis_mfa_bypass_hash('newuser') === '');
$deadline = function (): ?int { return aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json')['users']['newuser']['grace_until'] ?? null; };
t('a link starts no deadline of its own', $deadline() === null);
$t0 = time();
foreach ([
    'keeps the days that are left'                => [172800, 172800],
    'gives an hour when less is left'             => [600, 3600],
    'gives an hour when the deadline has passed'  => [-60, 3600],
] as $what => [$was, $want]) {
    $link = aegis_mfa_create_bypass_token('newuser', 3600);
    aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', function ($s) use ($t0, $was) { $s['users']['newuser']['grace_until'] = $t0 + $was; return $s; });
    aegis_mfa_consume_bypass_token('newuser', 'wrong', $t0);
    t("a wrong link leaves the deadline, then the right one $what", $deadline() === $t0 + $was
        && aegis_mfa_consume_bypass_token('newuser', $link, $t0) && $deadline() === $t0 + $want);
}
$link = aegis_mfa_create_bypass_token('newuser', 3600);
aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', function ($s) { $s['users']['newuser']['grace_until'] = 0; return $s; });
t('a deadline that has not started is left for the sync', aegis_mfa_consume_bypass_token('newuser', $link) && $deadline() === 0);

$token2 = aegis_mfa_create_bypass_token('newuser', 3600);
t('expired bypass refused', aegis_mfa_consume_bypass_token('newuser', $token2, time() + 7200) === false);
t('a link waits until its last second and not after', aegis_mfa_bypass_hash('newuser', time() + 3590) !== ''
    && aegis_mfa_bypass_hash('newuser', time() + 3700) === '');
aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', function ($s) { $s['users']['newuser']['bypass_hash'] = 7; return $s; });
t('a hash that is not text is no link', aegis_mfa_bypass_hash('newuser') === '' && aegis_mfa_consume_bypass_token('newuser', $token2) === false);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', ['enabled' => false]);
aegis_mfa_config(true);
touch(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');
t('the flag keeps it off whatever config.json says', aegis_mfa_set_enabled(true) && aegis_mfa_enabled() === false);
unlink(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', ['enabled' => false]);
aegis_mfa_config(true);
t('set enabled true',  aegis_mfa_set_enabled(true) && aegis_mfa_config(true)['enabled'] === true);
t('set enabled false', aegis_mfa_set_enabled(false) && aegis_mfa_config(true)['enabled'] === false);

t('enforce now', aegis_mfa_enforce_now(5000) && aegis_mfa_config(true)['enforce_after'] === 5000);
t('dry run sets future', aegis_mfa_start_dry_run(24, 1000) && aegis_mfa_config(true)['enforce_after'] === 1000 + 24 * 3600);
t('set grace days', aegis_mfa_set_grace_days(14) && aegis_mfa_config(true)['grace_period_days'] === 14);
aegis_mfa_save_failed('');
foreach ([-5, 91, 9999, PHP_INT_MAX] as $bad) {
    t("grace refuses $bad", aegis_mfa_set_grace_days($bad) === false && aegis_mfa_config(true)['grace_period_days'] === 14);
}
t('a refused grace is not a failed save', aegis_mfa_save_failed() === '');
t('grace takes its upper limit', aegis_mfa_grace_max() === 90 && aegis_mfa_set_grace_days(90)
    && aegis_mfa_config(true)['grace_period_days'] === 90);
t('grace takes 0', aegis_mfa_set_grace_days(0) && aegis_mfa_config(true)['grace_period_days'] === 0);

t('valid v4 cidr',   aegis_mfa_valid_cidr('10.0.0.0/24') === true);
t('valid v4 bare',   aegis_mfa_valid_cidr('10.0.0.4') === true);
t('valid v6 cidr',   aegis_mfa_valid_cidr('fd00::/64') === true);
t('valid v6 bare',   aegis_mfa_valid_cidr('::1') === true);
t('invalid junk',    aegis_mfa_valid_cidr('banana') === false);
t('invalid bits',    aegis_mfa_valid_cidr('10.0.0.0/xx') === false);
t('invalid v4 /33',  aegis_mfa_valid_cidr('10.0.0.0/33') === false);
t('invalid empty',   aegis_mfa_valid_cidr('') === false);

aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/config.json', function ($c) {
    $c['trust_lan'] = ['10.0.0.0/24', '0.0.0.0/0', 'junk/0', 7, '::/0', '0.0.0.0/1'];
    return $c;
});
aegis_mfa_config(true);
t('stored entries that cover every address are found', aegis_mfa_trust_everyone() === ['0.0.0.0/0', '::/0']);
t('and still let every address through until they are saved away', aegis_mfa_ip_trusted('198.51.100.9') && aegis_mfa_ip_trusted('2001:db8::9'));
$r = aegis_mfa_set_trust_lan(['0.0.0.0/0', '10.0.0.0/24', '::/0', 'banana', '10.9.0.0/00', '0.0.0.0/0']);
t('trust lan keeps every /0 out', $r['accepted'] === ['10.0.0.0/24']
    && $r['everyone'] === ['0.0.0.0/0', '::/0', '10.9.0.0/00'] && $r['rejected'] === ['banana']);
t('trust lan saved without them', aegis_mfa_config(true)['trust_lan'] === ['10.0.0.0/24'] && aegis_mfa_trust_everyone() === []);
$r = aegis_mfa_set_trust_lan(['10.0.0.0/8', 'fc00::/7', '0.0.0.0', '0.0.0.0/1', '192.168.10.0/24']);
t('trust lan takes wide networks and a bare 0.0.0.0', $r['everyone'] === [] && $r['rejected'] === []
    && count($r['accepted']) === 5);

$r = aegis_mfa_set_trust_lan(['10.0.0.0/24', 'banana', '192.168.1.0/24', '10.0.0.0/24', '  ']);
t('trust lan accepts good', $r['accepted'] === ['10.0.0.0/24', '192.168.1.0/24']);
t('trust lan rejects bad',  $r['rejected'] === ['banana'] && $r['everyone'] === []);
t('trust lan dedups',       count($r['accepted']) === 2);
t('trust lan persisted',    aegis_mfa_config(true)['trust_lan'] === ['10.0.0.0/24', '192.168.1.0/24']);

$rp = aegis_mfa_set_trusted_proxies(['203.0.113.7', 'nope', '::1']);
t('proxies accept good', $rp['accepted'] === ['203.0.113.7', '::1']);
t('proxies reject bad',  $rp['rejected'] === ['nope']);
t('one bad address saves nothing', $rp['ok'] === false && aegis_mfa_config(true)['trusted_proxies'] === []);
$rp = aegis_mfa_set_trusted_proxies(['203.0.113.7', ' FD00:0:0::8 ', '203.0.113.7', '::FFFF:192.0.2.9']);
t('proxies saved once each, in the form the server reports', $rp['ok'] === true && $rp['rejected'] === []
    && aegis_mfa_config(true)['trusted_proxies'] === ['203.0.113.7', 'fd00::8', '::ffff:192.0.2.9']);
foreach (['192.168.1.1o', '10.0.0.0/24', '10.0.0', 'proxy.lan', '1.2.3.4:80', '[fd00::8]', '<b>'] as $junk) {
    $rp = aegis_mfa_set_trusted_proxies([$junk]);
    t("proxies refuse $junk", $rp['ok'] === false && $rp['rejected'] === [$junk]
        && aegis_mfa_config(true)['trusted_proxies'] === ['203.0.113.7', 'fd00::8', '::ffff:192.0.2.9']);
}
t('proxies cleared', aegis_mfa_set_trusted_proxies([])['ok'] === true && aegis_mfa_config(true)['trusted_proxies'] === []);

if (is_executable('/bin/bash')) {
    $inc = $work . '/inc';
    @mkdir($inc, 0700, true);
    @mkdir($work . '/emhttp', 0700, true);
    foreach (['AegisMfaAdmin.php', 'AegisMfaInstall.php'] as $f) {
        file_put_contents($inc . '/' . $f, '<?php'
            . " defined('AEGIS_MFA_FLASH_DIR') || define('AEGIS_MFA_FLASH_DIR', " . var_export(AEGIS_MFA_FLASH_DIR, true) . ');'
            . " defined('AEGIS_MFA_STATE_DIR') || define('AEGIS_MFA_STATE_DIR', " . var_export(AEGIS_MFA_STATE_DIR, true) . ');'
            . " defined('AEGIS_MFA_EMHTTP') || define('AEGIS_MFA_EMHTTP', " . var_export($work . '/emhttp', true) . ');'
            . " defined('AEGIS_MFA_SESSION_DIR') || define('AEGIS_MFA_SESSION_DIR', " . var_export(AEGIS_MFA_SESSION_DIR, true) . ');'
            . ' require ' . var_export(dirname(__DIR__) . '/source/include/' . $f, true) . ';');
    }
    $CLI = $work . '/aegis-mfa';
    file_put_contents($CLI, preg_replace(['/^PHP=.*$/m', '/^INC=.*$/m'], ['PHP=' . PHP_BINARY, 'INC=' . $inc],
        (string)file_get_contents(dirname(__DIR__) . '/source/scripts/aegis-mfa')));
    function cli(string ...$args): array {
        global $CLI;
        $cmd = '/bin/bash ' . escapeshellarg($CLI);
        foreach ($args as $a) $cmd .= ' ' . escapeshellarg($a);
        $out = [];
        exec($cmd . ' 2>&1', $out, $rc);
        return [$rc, $out];
    }
    $proxies = function () { return aegis_mfa_config(true)['trusted_proxies']; };

    [$rc, $out] = cli('proxies');
    t('cli proxies shows an empty list', $rc === 0 && $out === ['trusted proxies: none']);
    [$rc, $out] = cli('proxies', '203.0.113.7', 'FD00::8');
    t('cli proxies sets the list', $rc === 0 && $out === ['trusted proxies: 203.0.113.7, fd00::8']
        && $proxies() === ['203.0.113.7', 'fd00::8']);
    [$rc, $out] = cli('proxies', '203.0.113.9', '192.168.1.1o');
    t('cli proxies refuses the whole list on one bad address', $rc === 1
        && $out === ['Not an address: "192.168.1.1o"', 'Nothing was changed.']
        && $proxies() === ['203.0.113.7', 'fd00::8']);
    foreach (["'); echo 'INJ'.'ECTED'; ('", '$(echo INJECTED)', '`echo INJECTED`', '"; echo INJECTED; "', "-r", "--"] as $hostile) {
        [$rc, $out] = cli('proxies', $hostile);
        t('cli proxies treats an argument as data: ' . $hostile, $rc === 1 && count($out) === 2
            && $out[1] === 'Nothing was changed.' && !in_array('INJECTED', $out, true)
            && $proxies() === ['203.0.113.7', 'fd00::8']);
    }
    [$rc, $out] = cli('proxies', '', '  ');
    t('cli proxies ignores blank arguments', $rc === 0 && $out === ['trusted proxies: 203.0.113.7, fd00::8']
        && $proxies() === ['203.0.113.7', 'fd00::8']);
    [$rc, $out] = cli('status');
    t('cli status lists the proxies', in_array('trusted proxies: 203.0.113.7, fd00::8', $out, true));

    $cfgFile = AEGIS_MFA_FLASH_DIR . '/config.json';
    $keep = (string)file_get_contents($cfgFile);
    file_put_contents($cfgFile, rtrim($keep, "}\n \t"));
    [$rc, $out] = cli('proxies', '203.0.113.9');
    t('cli proxies reports a settings file it could not write', $rc === 1 && count($out) === 1
        && strpos($out[0], 'Not saved: config.json') === 0 && file_get_contents($cfgFile) === rtrim($keep, "}\n \t"));
    [$rc, $out] = cli('status');
    t('cli status names a settings file it cannot read',
        ($out[0] ?? '') === 'config.json: cannot be read as JSON and counts as empty. Fix it or remove it.');
    file_put_contents($cfgFile, $keep);

    [$rc, $out] = cli('proxies', 'none');
    t('cli proxies none clears the list', $rc === 0 && $out === ['trusted proxies: none'] && $proxies() === []);
    [$rc, $out] = cli('nonsense');
    t('cli usage names the command', $rc === 1 && strpos($out[0] ?? '', 'proxies [none|address ...]') !== false
        && strpos($out[0] ?? '', 'unlock <account>') !== false);

    $plain = function (array $out): bool { return !preg_grep('/Array|=>|^\s*[()]\s*$/', $out); };
    $has = function (string $re, array $out): bool { return (bool)preg_grep($re, $out); };
    $flagFile = AEGIS_MFA_FLASH_DIR . '/DISABLE.flag';
    $keep = (string)file_get_contents($cfgFile);
    aegis_mfa_write_json($cfgFile, ['enabled' => false, 'enforce_after' => 0, 'trust_lan' => ['::/0', '10.0.0.0/8']]);
    touch($flagFile);
    [$rc, $out] = cli('status');
    t('cli status says the flag keeps it off', ($out[0] ?? '') === 'enabled: no, DISABLE.flag is on the flash drive (aegis-mfa enable removes it)');
    t('cli status prints the login patches as one line', $plain($out) && in_array('login patches: 0 of 2 in place', $out, true));
    t('cli status does not say enforcing while MFA is off', array_slice($out, 1, 2) === ['enforcing: no', 'status: Off']);
    t('cli status names a stored entry that covers every address',
        in_array('  ::/0 covers every address, so nobody is asked for a code', $out, true) && !$has('/10\.0\.0\.0\/8 covers/', $out));
    $secFile = AEGIS_MFA_FLASH_DIR . '/secrets.json';
    $flash = function () use ($cfgFile, $secFile, $flagFile) {
        clearstatcache();
        return [file_get_contents($cfgFile), fileinode($cfgFile), file_get_contents($secFile), fileinode($secFile), is_file($flagFile)];
    };
    $was = $flash();
    [$rc, $out] = cli('enable');
    t('cli enable refuses when the login files cannot be patched', $rc === 1 && $out === ['login patches: 0 of 2 in place (missing:auth)',
        'Could not enable: the Unraid login files are not in the expected shape. Nothing was changed and MFA stays off.']);
    t('a refused cli enable leaves the flash drive as it was, the flag included', $flash() === $was);
    unlink($flagFile);
    aegis_mfa_write_json($cfgFile, ['enabled' => true, 'enforce_after' => 5000]);
    $was = $flash();
    [$rc, $out] = cli('enable');
    t('cli enable on a server that is already enabled says logins are not protected', $rc === 1 && $out === ['login patches: 0 of 2 in place (missing:auth)',
        'MFA is enabled but the login patches are not active, logins are not protected right now.'] && $flash() === $was);
    [$rc, $out] = cli('status');
    t('cli status does not say enforcing without the login patches',
        array_slice($out, 0, 4) === ['enabled: yes', 'enforcing: no', 'status: Not protecting', 'login patches: 0 of 2 in place']);

    @mkdir($work . '/emhttp/webGui/include', 0700, true);
    copy(__DIR__ . '/fixtures/auth-request.vanilla.php', $work . '/emhttp/auth-request.php');
    copy(__DIR__ . '/fixtures/login.vanilla.php', $work . '/emhttp/webGui/include/.login.php');
    aegis_mfa_write_json($cfgFile, ['enabled' => false, 'enforce_after' => 0]);
    touch($flagFile);
    $stamp = time();
    [$rc, $out] = cli('enable');
    clearstatcache();
    $now = aegis_mfa_config(true);
    t('cli enable removes the flag and says so', $rc === 0 && ($out[0] ?? '') === 'DISABLE.flag removed from the flash drive.' && !is_file($flagFile));
    t('cli enable starts the dry run on a server that never had one', $now['enabled'] === true && abs($now['enforce_after'] - $stamp - 86400) <= 5);
    t('cli enable prints plain lines', $plain($out) && in_array('login patches: 2 of 2 in place', $out, true)
        && $has('/^sessions held for a code: \d+, released: \d+$/', $out) && $has('/^users synced, added: \d+$/', $out));
    t('cli enable says until when the dry run lasts',
        strpos((string)end($out), 'MFA enabled. Dry run until ' . date('Y-m-d H:i', $now['enforce_after']) . ',') === 0);
    $dryUntil = $now['enforce_after'];
    [$rc, $out] = cli('status');
    t('cli status in the dry run', array_slice($out, 0, 3) === ['enabled: yes',
        'enforcing: no (dry-run until ' . date('Y-m-d H:i', $dryUntil) . ')', 'status: Dry-run']);
    $after = function (): int { return (int)aegis_mfa_config(true)['enforce_after']; };
    [$rc, $out] = cli('enforce', 'now');
    t('cli enforce now', $rc === 0 && $out === ['Enforcing now. Enrolled users will see the 2FA challenge on their next login.']
        && $after() <= time() && $after() > time() - 60);
    [$rc, $out] = cli('status');
    t('cli status when it enforces', array_slice($out, 0, 3) === ['enabled: yes', 'enforcing: yes', 'status: Protecting']);
    [$rc, $out] = cli('enforce', '48h');
    t('cli enforce with hours starts a dry run', $rc === 0 && abs($after() - time() - 48 * 3600) <= 5 && $out === ['Dry run for 48h. MFA is enabled but enrolled users keep signing in',
        'with the password alone until ' . date('Y-m-d H:i', $after()) . '.']);
    mkdir($cfgFile . '.tmp');
    foreach (['now', '24h'] as $arg) {
        $was = $flash();
        [$rc, $out] = cli('enforce', $arg);
        t("cli enforce $arg does not claim a change it could not save", $rc === 1 && count($out) === 1
            && strpos($out[0], 'Not saved: config.json') === 0 && $flash() === $was);
    }
    rmdir($cfgFile . '.tmp');
    $loginFile = $work . '/emhttp/webGui/include/.login.php';
    $patched = (string)file_get_contents($loginFile);
    copy(__DIR__ . '/fixtures/login.vanilla.php', $loginFile);
    [$rc, $out] = cli('enforce', 'now');
    t('cli enforce now does not promise a code prompt without the login patches', $rc === 0 && $after() <= time()
        && $out === ['The dry run is over, but logins are not protected right now. aegis-mfa status says more.']);
    file_put_contents($loginFile, $patched);
    foreach (['switched off' => false, 'held off by the flag' => true] as $why => $flagged) {
        aegis_mfa_set_config(['enabled' => $flagged, 'enforce_after' => 0]);
        if ($flagged) touch($flagFile);
        foreach (['now', '24h'] as $arg) {
            $was = $flash();
            [$rc, $out] = cli('enforce', $arg);
            t("cli enforce $arg while MFA is $why changes nothing and says so", $rc === 1 && $flash() === $was
                && $out === ['MFA is off, nothing was changed. Turn it on first with aegis-mfa enable.']);
        }
        @unlink($flagFile);
    }
    clearstatcache();
    aegis_mfa_set_config(['enabled' => true, 'enforce_after' => $dryUntil]);
    [$rc, $out] = cli('enable');
    t('cli enable again keeps the date of the dry run', $rc === 0 && aegis_mfa_config(true)['enforce_after'] === $dryUntil && ($out[0] ?? '') === 'login patches: 2 of 2 in place');
    [$rc, $out] = cli('reconcile');
    t('cli reconcile prints plain lines', $plain($out) && count($out) === 3 && $out[0] === 'enabled: yes'
        && $out[1] === 'login patches: 2 of 2 in place' && $has('/^sessions held for a code: \d+, released: \d+$/', $out));
    [$rc, $out] = cli('disable');
    t('cli disable prints plain lines', $rc === 0 && $plain($out) && count($out) === 3 && $out[0] === 'login patches: 0 of 2 in place'
        && $out[2] === 'MFA disabled. Password-only login is active.' && aegis_mfa_config(true)['enabled'] === false);

    aegis_mfa_set_enabled(true);
    cli('reconcile');
    mkdir($cfgFile . '.tmp');
    [$rc, $out] = cli('disable');
    rmdir($cfgFile . '.tmp');
    t('cli disable does not claim a switch it could not save', $rc === 1 && aegis_mfa_config(true)['enabled'] === true
        && !in_array('MFA disabled. Password-only login is active.', $out, true) && $has('/^Not saved: config\.json/', $out)
        && end($out) === '  bash /boot/config/plugins/aegis.mfa/recover.sh');
    $admin = $inc . '/AegisMfaAdmin.php';
    $adminWas = (string)file_get_contents($admin);
    file_put_contents($admin, '<?php function broken( {');
    [$rc, $out] = cli('disable');
    [$rcSt, $outSt] = cli('status');
    file_put_contents($admin, $adminWas);
    t('cli disable does not claim anything when php stops', $rc === 1 && !in_array('MFA disabled. Password-only login is active.', $out, true)
        && end($out) === '  bash /boot/config/plugins/aegis.mfa/recover.sh');
    t('cli status says that it could not be read', $rcSt === 1 && strpos((string)end($outSt), 'The status could not be read') === 0);
    [$rc, $out] = cli('disable');
    t('cli disable works again after both', $rc === 0 && end($out) === 'MFA disabled. Password-only login is active.');
    file_put_contents($cfgFile, $keep);
    aegis_mfa_config(true);
    @unlink(AEGIS_MFA_FLASH_DIR . '/secrets.json');

    $lk = aegis_mfa_config(true)['lockout'];
    for ($i = 1; $i <= $lk['account_threshold']; $i++) aegis_mfa_record_failure("10.4.0.$i", 'root', null, true);
    t('cli: the account is locked', aegis_mfa_lock_remaining('', null, 'root') > 0);
    aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['users' => ['root' => ['status' => 'enrolled'], 'media' => ['status' => 'enrolled']]]);
    [$rc, $out] = cli('status');
    $mins = (int)ceil($lk['lock_seconds'] / 60);
    t('cli status names a locked account', in_array("  user root: enrolled, codes locked for $mins min (aegis-mfa unlock root)", $out, true)
        && in_array('  user media: enrolled', $out, true));
    foreach (['', '../x', "ro'ot", '$(echo INJECTED)', 'root; echo INJECTED', str_repeat('a', 33)] as $bad) {
        [$rc, $out] = cli('unlock', $bad);
        t('cli unlock refuses ' . json_encode($bad), $rc === 1 && $out === ['usage: aegis-mfa unlock <account>']
            && aegis_mfa_lock_remaining('', null, 'root') > 0);
    }
    [$rc, $out] = cli('unlock');
    t('cli unlock without a name prints the usage', $rc === 1 && $out === ['usage: aegis-mfa unlock <account>']);
    [$rc, $out] = cli('unlock', 'media');
    t('cli unlock of an account without failures', $rc === 0 && $out === ['No failed codes on record for media, nothing to clear.']
        && aegis_mfa_lock_remaining('', null, 'root') > 0);
    [$rc, $out] = cli('unlock', 'root');
    t('cli unlock lifts the lock', $rc === 0 && $out === ['Failed codes for root cleared, codes are accepted again.']
        && aegis_mfa_lock_remaining('', null, 'root') === 0);
    [$rc, $out] = cli('status');
    t('cli status after the unlock', in_array('  user root: enrolled', $out, true));
    @unlink(aegis_mfa_lockout_path());
    @unlink(AEGIS_MFA_FLASH_DIR . '/secrets.json');
}

$CONFIG = AEGIS_MFA_FLASH_DIR . '/config.json';
touch($CONFIG, 1000);
clearstatcache();
$ino = fileinode($CONFIG);
t('saving the same values reports ok', aegis_mfa_set_grace_days(0) && aegis_mfa_set_enabled(false)
    && aegis_mfa_set_trust_lan(['10.0.0.0/24', '192.168.1.0/24'])['ok'] === true);
clearstatcache();
t('saving the same values leaves the file alone', filemtime($CONFIG) === 1000 && fileinode($CONFIG) === $ino);
$keepCfg = (string)file_get_contents($CONFIG);
file_put_contents($CONFIG, rtrim($keepCfg, "}\n \t"));
aegis_mfa_save_failed('');
t('a broken settings file is not overwritten', aegis_mfa_set_enabled(true) === false
    && file_get_contents($CONFIG) === rtrim($keepCfg, "}\n \t") && aegis_mfa_save_failed() === 'config.json');
t('a broken settings file reads as off',       aegis_mfa_config(true)['enabled'] === false);
file_put_contents($CONFIG, $keepCfg);
aegis_mfa_config(true);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'root' => ['status' => 'enrolled', 'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
               'backup_codes' => array_fill(0, 10, '$2y$dummy'), 'backup_codes_used' => [1, 2]],
]]);
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', ['enabled' => true, 'grace_period_days' => 7]);
aegis_mfa_config(true);

$SECRETS = AEGIS_MFA_FLASH_DIR . '/secrets.json';
$keepSecrets = (string)file_get_contents($SECRETS);
file_put_contents($SECRETS, substr($keepSecrets, 0, 60));
$sessOther = fake_session('other', $ROOT_IN);
$sessHeld  = fake_session('held', 'unraid_login|i:1;amfa_onhold|s:4:"root";');
$sessNear  = fake_session('near', 'unraid_login|i:1;unraid_user|s:5:"rootx";note|s:4:"root";');
$sessJunk  = fake_session('junk', 'unraid_user root, not a session');
$sessGhost = fake_session('ghost', 'unraid_login|i:1;unraid_user|s:5:"ghost";');
file_put_contents(AEGIS_MFA_SESSION_DIR . '/notes', $ROOT_IN);
file_put_contents($OWN, $ROOT_IN);
t('reset refuses a cut-off enrolment file', aegis_mfa_reset_user('root', true, 1000) === false
    && file_get_contents($SECRETS) === substr($keepSecrets, 0, 60));
t('a refused reset signs nobody out', is_file($sessOther) && is_file($sessHeld));
file_put_contents($SECRETS, $keepSecrets);
aegis_mfa_save_failed('');
t('reset of an account with no record changes nothing and signs nobody out', aegis_mfa_reset_user('ghost', true, 1000) === false
    && is_file($sessGhost) && file_get_contents($SECRETS) === $keepSecrets && aegis_mfa_save_failed() === '');

t('reset to pending', aegis_mfa_reset_user('root', true, 1000) === true);
clearstatcache();
t('reset signs the account out of other browsers', !is_file($sessOther) && !is_file($sessHeld));
t('reset keeps this browser', is_file($OWN) && file_get_contents($OWN) === $ROOT_IN);
t('reset keeps other accounts and files that are not sessions', is_file($sessAlice) && is_file($sessNear)
    && is_file($sessJunk) && is_file(AEGIS_MFA_SESSION_DIR . '/notes'));
t('reset status pending', aegis_mfa_user_status('root', 1000) === 'pending');
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('reset grace set', $sec['users']['root']['grace_until'] === 1000 + 7 * 86400);
t('reset dropped secret', !isset($sec['users']['root']['secret']));

t('regen non-enrolled null', aegis_mfa_begin_backup_regen('root') === null);
t('regen no state yet', aegis_mfa_regen_state() === null);

t('reset keeps an enrolled account seen', aegis_mfa_seen_webgui('root') === true);
t('reset stamps seen_at when it was missing', $sec['users']['root']['seen_at'] === 1000);
$amfaSum = aegis_mfa_admin_summary(function (string $db): array {
    if ($db === 'passwd') return ['root:x:0:0::/root:/bin/bash'];
    if ($db === 'shadow') return ['root:$6$a$h:19000:0:99999:7:::'];
    return [];
}, 1000);
t('reset account still counts as a webGUI account', $amfaSum['users'][0]['seen'] === true && $amfaSum['total_users'] === 1);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'root' => ['status' => 'enrolled', 'secret' => 'X', 'seen_at' => 77],
]]);
aegis_mfa_reset_user('root', true, 2000);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('reset keeps the first seen_at', $sec['users']['root']['seen_at'] === 77);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'root' => ['status' => 'pending', 'grace_until' => 5000],
]]);
aegis_mfa_reset_user('root', true, 2000);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('reset does not invent seen_at for an unseen account', !isset($sec['users']['root']['seen_at']));

$listed = function (string $db): array {
    return $db === 'passwd' ? ['root:x:0:0::/root:/bin/bash'] : ['root:$6$a$h:19000:0:99999:7:::'];
};
$until = function (): int { return (int)aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json')['users']['root']['grace_until']; };
foreach (['switched off' => [false, false], 'held off by DISABLE.flag' => [true, true]] as $why => [$on, $flag]) {
    aegis_mfa_set_enabled($on);
    if ($flag) touch(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');
    aegis_mfa_reset_user('root', true, 3000);
    aegis_mfa_sync_users($listed, 3500);
    t("reset while MFA is $why does not start the days", $until() === 0 && aegis_mfa_user_status('root', 9000000) === 'pending');
    @unlink(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');
    clearstatcache();
    aegis_mfa_set_enabled(true);
    aegis_mfa_sync_users($listed, 4000);
    t("and they start once it is on, after it was $why", $until() === 4000 + 7 * 86400);
}
aegis_mfa_reset_user('root', true, 6000);
t('reset while MFA is on starts them at once', $until() === 6000 + 7 * 86400);

t('unseen by default',   aegis_mfa_seen_webgui('root') === false);
t('mark seen writes',    aegis_mfa_mark_seen('root', 4242) === true);
t('seen after mark',     aegis_mfa_seen_webgui('root') === true);
t('mark seen idempotent', aegis_mfa_mark_seen('root', 9999) === false);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('seen_at keeps first',  $sec['users']['root']['seen_at'] === 4242);
t('empty user not marked',   aegis_mfa_mark_seen('') === false);
t('junk name not marked',    aegis_mfa_mark_seen('../../etc/passwd') === false);
t('spaced name not marked',  aegis_mfa_mark_seen('root x') === false);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => []]);
t('marked before any sync', aegis_mfa_mark_seen('root', 700) === true);
t('seen without a record',  aegis_mfa_seen_webgui('root') === true);
t('status stays none',      aegis_mfa_user_status('root', 700) === 'none');
$before = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('no status invented',     !isset($before['users']['root']['status']));

$getentRoot = function (string $db): array {
    if ($db === 'passwd') return ['root:x:0:0::/root:/bin/bash'];
    if ($db === 'shadow') return ['root:$6$a$h:19000:0:99999:7:::'];
    return [];
};
$r = aegis_mfa_sync_users($getentRoot, 800);
t('sync adopts the record', in_array('root', $r['added'], true));
$after = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('sync fills the status',  $after['users']['root']['status'] === 'pending');
t('sync keeps seen_at',     $after['users']['root']['seen_at'] === 700);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'root' => ['status' => 'enrolled', 'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
               'backup_codes' => array_fill(0, 10, '$2y$dummy'), 'backup_codes_used' => [0, 1, 2, 3]],
]]);
$new = aegis_mfa_begin_backup_regen('root');
t('regen returns 10 plain', is_array($new) && count($new) === 10);
t('regen format', (bool)preg_match('/^[0-9a-f]{5}-[0-9a-f]{5}$/', $new[0]));
t('regen state held', (aegis_mfa_regen_state()['user'] ?? '') === 'root');

$_SESSION['unraid_user'] = 'someone-else';
t('regen hidden from another account', aegis_mfa_regen_state() === null);
t('commit refused for another account',
    (aegis_mfa_commit_backup_regen($new[0])['reason'] ?? '') === 'no_regen');
$_SESSION['unraid_user'] = 'root';
t('regen back for its owner', (aegis_mfa_regen_state()['user'] ?? '') === 'root');

$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('regen defers the write', $sec['users']['root']['backup_codes'][0] === '$2y$dummy');
t('regen keeps old used',   $sec['users']['root']['backup_codes_used'] === [0, 1, 2, 3]);

t('regen bad confirm', (aegis_mfa_commit_backup_regen('00000-00000')['reason'] ?? '') === 'bad_confirm');
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('bad confirm writes nothing', $sec['users']['root']['backup_codes'][0] === '$2y$dummy');
t('bad confirm keeps state', aegis_mfa_regen_state() !== null);

t('regen commit ok, with spaces around the code and in place of its dash',
    (aegis_mfa_commit_backup_regen('  ' . str_replace('-', ' ', $new[4]) . "\t")['ok'] ?? false) === true);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('commit swaps the hashes', $sec['users']['root']['backup_codes'][0] !== '$2y$dummy');
t('commit spends the typed one', $sec['users']['root']['backup_codes_used'] === [4]);
t('commit remaining 9', aegis_mfa_backup_codes_remaining('root') === 9);
t('commit clears state', aegis_mfa_regen_state() === null);
t('commit twice refused', (aegis_mfa_commit_backup_regen($new[4])['reason'] ?? '') === 'no_regen');

t('spent code refused', aegis_mfa_consume_backup_code('root', $new[4]) === false);
t('fresh code accepted', aegis_mfa_consume_backup_code('root', $new[7]) === true);

aegis_mfa_begin_backup_regen('root');
aegis_mfa_cancel_backup_regen();
t('cancel drops state', aegis_mfa_regen_state() === null);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('cancel keeps old codes', count($sec['users']['root']['backup_codes']) === 10);

$keepSec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => []]);
t('regen dropped when not enrolled', aegis_mfa_regen_state() === null);
t('regen state really cleared',      !isset($_SESSION['aegis_mfa_regen']));
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', $keepSec);

$fresh = aegis_mfa_begin_backup_regen('root');
t('regen restarts fine', is_array($fresh) && count($fresh) === 10);
t('regen expires after 30 min',
    aegis_mfa_regen_state(time() + 1801) === null);

$fixture = function (string $db): array {
    if ($db === 'passwd') return [
        'root:x:0:0::/root:/bin/bash',
        'lazaros:x:1000:100::/home/lazaros:/bin/bash',
        'media:x:1001:100::/home/media:/bin/false',
    ];
    if ($db === 'shadow') return [
        'root:$6$a$h:19000:0:99999:7:::',
        'lazaros:$6$b$h:19000:0:99999:7:::',
        'media:$6$c$h:19000:0:99999:7:::',
    ];
    return [];
};
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'root'    => ['status' => 'enrolled', 'secret' => 'X', 'enrolled_at' => 900, 'seen_at' => 800,
                  'backup_codes' => array_fill(0, 10, 'h'), 'backup_codes_used' => [0]],
    'lazaros' => ['status' => 'pending', 'grace_until' => 5000, 'seen_at' => 850],
    'media'   => ['status' => 'pending', 'grace_until' => 100],
]]);
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'enforce_after' => 0, 'grace_period_days' => 7, 'trust_lan' => ['10.0.0.0/24']]);
aegis_mfa_config(true);

aegis_mfa_write_json(aegis_mfa_lockout_path(), ['failures' => [
    '1.1.1.1' => ['count' => 3, 'last_at' => 2000, 'locked_until' => 9999999999],
    '2.2.2.2' => ['count' => 2, 'last_at' => 2000, 'locked_until' => 0],
], 'accounts' => [
    'root'    => ['count' => 20, 'first_at' => 1900, 'locked_until' => 2600],
    'lazaros' => ['count' => 3, 'first_at' => 1900],
], 'day' => ['date' => date('Y-m-d', 2000), 'count' => 5]]);

$sum = aegis_mfa_admin_summary($fixture, 2000);
t('summary enabled',        $sum['enabled'] === true);
t('summary enforcing',      $sum['enforcing'] === true);
t('summary not dry-run',    $sum['dry_run'] === false);
t('summary enrolled count', $sum['enrolled'] === 1);
t('summary pending count',  $sum['pending'] === 1);
t('summary total counts seen only', $sum['total_users'] === 2);
t('summary lists everyone',         $sum['listed_users'] === 3);
$byName = [];
foreach ($sum['users'] as $su) $byName[$su['name']] = $su;
t('summary marks root seen',    $byName['root']['seen'] === true);
t('summary marks media unseen', $byName['media']['seen'] === false);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'root'  => ['status' => 'enrolled', 'secret' => 'X', 'enrolled_at' => 900],
    'media' => ['status' => 'pending', 'grace_until' => 100],
]]);
$s2 = aegis_mfa_admin_summary($fixture, 3000);
t('enrolled seen without seen_at', $s2['enrolled'] === 1 && $s2['total_users'] === 1);
t('helper agrees',                 aegis_mfa_seen_webgui('root') === true);
t('pending without seen_at unseen', aegis_mfa_seen_webgui('media') === false);
t('unseen still carries status', $byName['media']['status'] === 'locked');
t('summary locked ips',     $sum['locked_ips'] === 1);
t('summary failures today', $sum['failures_today'] === 5);
t('summary failures today is dated', aegis_mfa_admin_summary($fixture, 2000 + 86400)['failures_today'] === 0);
t('summary trust lan',      $sum['trust_lan'] === ['10.0.0.0/24'] && $sum['trust_everyone'] === []);
t('summary grace days',     $sum['grace_days'] === 7);

$byName = [];
foreach ($sum['users'] as $u) $byName[$u['name']] = $u;
t('summary root enrolled',  $byName['root']['status'] === 'enrolled');
t('summary root backups',   $byName['root']['backup_remaining'] === 9);
t('summary media locked',   $byName['media']['status'] === 'locked');
t('summary lazaros pending', $byName['lazaros']['status'] === 'pending');
t('summary: locked codes with the seconds left and the count', $byName['root']['codes_wait'] === 600 && $byName['root']['codes_failed'] === 20);
t('summary: a count below the limit is no lock', $byName['lazaros']['codes_wait'] === 0 && $byName['lazaros']['codes_failed'] === 3
    && $byName['media']['codes_wait'] === 0 && $byName['media']['codes_failed'] === 0);
t('summary: a lock that ran out is no lock', aegis_mfa_admin_summary($fixture, 2600)['users'][0]['codes_wait'] === 0);

aegis_mfa_start_dry_run(24, 2000);
$sum = aegis_mfa_admin_summary($fixture, 2000);
t('summary dry-run true', $sum['dry_run'] === true);
t('summary enforcing false in dry-run', $sum['enforcing'] === false);

$words = function (int $now) { return array_map(function ($p) use ($now) { return aegis_mfa_status($p, $now); }, ['full', 'partial', 'none']); };
t('status: the dry run needs the login patches too', $words(2000) === ['Dry-run', 'Not protecting', 'Not protecting']);
t('status: after the dry run', $words(2000 + 86400) === ['Protecting', 'Not protecting', 'Not protecting']);
$keepSecrets = (string)file_get_contents($SECRETS);
file_put_contents($SECRETS, substr($keepSecrets, 0, 60));
t('status: an unreadable enrolment file', $words(2000) === array_fill(0, 3, 'Not protecting') && aegis_mfa_status('full', 2000 + 86400) === 'Not protecting');
file_put_contents($SECRETS, $keepSecrets);
aegis_mfa_set_config_key('trust_lan', ['10.0.0.0/24', '0.0.0.0/0']);
t('status: a stored entry for every address', aegis_mfa_status('full', 2000 + 86400) === 'Not protecting');
aegis_mfa_set_config_key('trust_lan', ['10.0.0.0/24']);
aegis_mfa_set_enabled(false);
t('status: off, whatever the login files hold', $words(2000 + 86400) === ['Off', 'Off', 'Off']);
aegis_mfa_set_enabled(true);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => []]);
$pkEnr = aegis_mfa_begin_enrollment('pkuser', 'Aegis MFA', 'raptor1', 'passkey');
t('passkey begin method',        $pkEnr['method'] === 'passkey');
t('passkey begin no secret',     !isset($pkEnr['secret']));
t('passkey begin 10 backup codes', count($pkEnr['backup_codes']) === 10);
t('passkey begin state method',  aegis_mfa_enroll_state()['method'] === 'passkey');
t('passkey begin ok flag unset', aegis_mfa_enroll_state()['passkey_ok'] === false);

$res = aegis_mfa_commit_enrollment($pkEnr['backup_codes'][0]);
t('passkey commit before verify refused', ($res['ok'] ?? true) === false);
t('passkey commit before verify reason',  ($res['reason'] ?? '') === 'passkey_not_verified');

$_SESSION['aegis_mfa_enroll']['passkey_ok']   = true;
$_SESSION['aegis_mfa_enroll']['passkey_cred'] = [
    'id' => 'test-cred-id', 'public_key' => ['kty' => 2, 'crv' => 1, 'x' => 'eA==', 'y' => 'eQ=='],
    'sign_count' => 0, 'created_at' => time(), 'last_used_at' => null, 'label' => 'Passkey',
];
$confirm = $pkEnr['backup_codes'][3];
$res = aegis_mfa_commit_enrollment($confirm);
t('passkey commit ok',           ($res['ok'] ?? false) === true);
t('passkey commit clears session', aegis_mfa_enroll_state() === null);

$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('passkey user enrolled',          $sec['users']['pkuser']['status'] === 'enrolled');
t('passkey user no totp secret',    !isset($sec['users']['pkuser']['secret']));
t('passkey user has one passkey',   count($sec['users']['pkuser']['passkeys']) === 1);
t('passkey user passkey id',        $sec['users']['pkuser']['passkeys'][0]['id'] === 'test-cred-id');
t('passkey user backup codes stored', count($sec['users']['pkuser']['backup_codes']) === 10);
t('passkey user confirm consumed',  $sec['users']['pkuser']['backup_codes_used'] === [3]);

$_SESSION['unraid_user'] = 'pkuser';
unset($_SESSION['aegis_mfa'], $_SESSION['aegis_mfa_token_ok']);
t('access ok for a user with no record yet', aegis_mfa_setup_access_ok('freshuser') === true);
t('access denied for enrolled, unverified, no token', aegis_mfa_setup_access_ok('pkuser') === false);
aegis_mfa_mark_verified('pkuser');
t('access ok once session verified', aegis_mfa_setup_access_ok('pkuser') === true);
unset($_SESSION['aegis_mfa']);
$_SESSION['aegis_mfa_token_ok'] = ['user' => 'pkuser', 'until' => time() + 3600];
t('access ok with a valid bypass token', aegis_mfa_setup_access_ok('pkuser') === true);
$_SESSION['aegis_mfa_token_ok'] = ['user' => 'pkuser', 'until' => time() - 1];
t('access denied with an expired bypass token', aegis_mfa_setup_access_ok('pkuser') === false);
unset($_SESSION['aegis_mfa_token_ok']);
t('access denied for an empty user', aegis_mfa_setup_access_ok('') === false);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'onlypasskey' => [
        'status' => 'enrolled', 'backup_codes' => array_fill(0, 10, 'h'), 'backup_codes_used' => [0],
        'passkeys' => [['id' => 'pk-a', 'public_key' => [], 'sign_count' => 0, 'label' => 'Only one']],
    ],
    'both' => [
        'status' => 'enrolled', 'secret' => 'X', 'backup_codes' => array_fill(0, 10, 'h'), 'backup_codes_used' => [0],
        'passkeys' => [['id' => 'pk-b', 'public_key' => [], 'sign_count' => 0, 'label' => 'Backup factor']],
    ],
]]);

aegis_mfa_save_failed('');
$r = aegis_mfa_remove_passkey('onlypasskey', 'pk-a');
t('remove last factor refused', ($r['ok'] ?? true) === false);
t('remove last factor reason',  ($r['reason'] ?? '') === 'last_factor');
t('a refusal is not reported as a failed save', aegis_mfa_save_failed() === '');
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('remove last factor kept the passkey', count($sec['users']['onlypasskey']['passkeys']) === 1);

$r = aegis_mfa_remove_passkey('both', 'pk-b');
t('remove passkey with a totp backup ok', ($r['ok'] ?? false) === true);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('remove passkey with a totp backup removed', count($sec['users']['both']['passkeys']) === 0);

$r = aegis_mfa_remove_passkey('both', 'no-such-id');
t('remove unknown passkey id refused', ($r['ok'] ?? true) === false);
t('remove unknown passkey reason',     ($r['reason'] ?? '') === 'not_found');

$label = function (): string {
    return aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json')['users']['onlypasskey']['passkeys'][0]['label'];
};
t('label rule: trims and joins spaces', aegis_mfa_passkey_label("  My \t phone\n") === 'My phone');
t('label rule: nothing becomes Passkey', aegis_mfa_passkey_label('  ') === 'Passkey' && aegis_mfa_passkey_label('') === 'Passkey');
t('label rule: 60 characters, not bytes', aegis_mfa_passkey_label(str_repeat("\u{3c9}", 80)) === str_repeat("\u{3c9}", 60));
t('label rule: broken UTF-8 becomes Passkey', aegis_mfa_passkey_label("\xff\xfe") === 'Passkey');
t('label rule: control characters go', aegis_mfa_passkey_label("a\x00b\x1bc") === 'a b c');
t('label rule: markup stays text', aegis_mfa_passkey_label('<b>"x"</b>') === '<b>"x"</b>');
t('rename applies the label rule', aegis_mfa_rename_passkey('onlypasskey', 'pk-a', " Key\n1 ") === true && $label() === 'Key 1');
t('rename to nothing gives Passkey', aegis_mfa_rename_passkey('onlypasskey', 'pk-a', '') === true && $label() === 'Passkey');
t('rename with a name that is not text still saves a file that reads back',
    aegis_mfa_rename_passkey('onlypasskey', 'pk-a', "\xc3\x28") === true && $label() === 'Passkey'
    && aegis_mfa_save_failed() === '');
touch(AEGIS_MFA_FLASH_DIR . '/secrets.json', 1000);
clearstatcache();
t('rename to the same name leaves the file alone', aegis_mfa_rename_passkey('onlypasskey', 'pk-a', 'Passkey') === true
    && filemtime(AEGIS_MFA_FLASH_DIR . '/secrets.json') === 1000);

t('name rule: its own name stays', aegis_mfa_passkey_name(['label' => 'My phone']) === 'My phone');
foreach ([['label' => 'Passkey'], ['id' => 'x'], ['label' => ['x']], ['label' => 5], 'x', null] as $pk) {
    t('name rule: Passkey for ' . json_encode($pk), aegis_mfa_passkey_name($pk) === 'Passkey');
}
$words = [];
foreach (glob(__DIR__ . '/../source/languages/*.js') as $f) {
    $lang = basename($f, '.js');
    file_put_contents(AEGIS_MFA_DYNAMIX_CFG, "[display]\nlocale=\"$lang\"\n");
    $words[] = $word = aegis_mfa_messages(true)['Passkey'] ?? '';
    t("name rule in $lang", $word !== '' && aegis_mfa_passkey_name(['label' => 'Passkey']) === $word
        && aegis_mfa_passkey_name(['label' => 'My phone']) === 'My phone');
    t("label rule in $lang: the word of the language is Passkey", aegis_mfa_passkey_label(" $word ") === 'Passkey');
    t("rename in $lang to the name on the page leaves the file alone",
        aegis_mfa_rename_passkey('onlypasskey', 'pk-a', $word) === true && filemtime(AEGIS_MFA_FLASH_DIR . '/secrets.json') === 1000);
    clearstatcache();
}
t('some languages have their own word', count(array_unique($words)) > 1);
unlink(AEGIS_MFA_DYNAMIX_CFG);
aegis_mfa_messages(true);

t('rename passkey', aegis_mfa_rename_passkey('onlypasskey', 'pk-a', 'My phone') === true);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('rename passkey persisted',   $sec['users']['onlypasskey']['passkeys'][0]['label'] === 'My phone');
t('rename unknown passkey no-op', aegis_mfa_rename_passkey('onlypasskey', 'nope', 'X') === false);
t('refusals so far left no failed save behind', aegis_mfa_save_failed() === '');

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'onlypasskey' => [
        'status' => 'enrolled', 'backup_codes' => array_fill(0, 10, 'h'), 'backup_codes_used' => [0],
        'passkeys' => [['id' => 'pk-a', 'public_key' => [], 'sign_count' => 0, 'label' => 'My phone']],
    ],
    'both' => [
        'status' => 'enrolled', 'backup_codes' => array_fill(0, 10, 'h'), 'backup_codes_used' => [0],
        'passkeys' => [['id' => 'pk-b', 'public_key' => [], 'sign_count' => 0, 'label' => 'Backup factor']],
    ],
    'gone' => ['status' => 'pending', 'grace_until' => 9999999999,
        'passkeys' => [['id' => 'pk-g', 'public_key' => [], 'sign_count' => 0, 'label' => 'Stale']]],
]]);
$r = aegis_mfa_remove_passkey('both', 'pk-b');
t('remove last factor refused once the totp is gone', ($r['reason'] ?? '') === 'last_factor');
$r = aegis_mfa_remove_passkey('gone', 'pk-g');
t('remove on a pending account refused', ($r['reason'] ?? '') === 'not_enrolled');
t('rename on a pending account refused', aegis_mfa_rename_passkey('gone', 'pk-g', 'X') === false);
$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('refusals left the file alone', $sec['users']['both']['passkeys'][0]['label'] === 'Backup factor'
    && $sec['users']['gone']['passkeys'][0]['label'] === 'Stale');

$_SESSION['unraid_user'] = 'onlypasskey';
t('begin totp add for an unenrolled account', aegis_mfa_begin_totp_add('nosuchuser') === null);

$add = aegis_mfa_begin_totp_add('onlypasskey');
t('begin totp add returns a secret', is_array($add) && !empty($add['secret']));
t('begin totp add returns a uri',    is_array($add) && strpos($add['uri'], 'otpauth://') === 0);

$state = aegis_mfa_totp_add_state();
t('totp add state visible to the same session', $state !== null && $state['user'] === 'onlypasskey');
t('totp add state has no stored uri, only the secret it derives from', !array_key_exists('uri', $state));
t('totp add state can rebuild the same uri begin() returned', is_array($state)
    && aegis_totp_uri($state['secret'], $state['user'] . '@' . aegis_mfa_server_name(), 'Aegis MFA') === $add['uri']);

$_SESSION['unraid_user'] = 'both';
t('totp add state hidden from a different session', aegis_mfa_totp_add_state() === null);
$_SESSION['unraid_user'] = 'onlypasskey';

$r = aegis_mfa_commit_totp_add('000000');
t('commit totp add rejects a wrong code', ($r['ok'] ?? true) === false);
t('commit totp add wrong code reason',    ($r['reason'] ?? '') === 'bad_code');

$stepAdd = intdiv(time(), 30);
$r = aegis_mfa_commit_totp_add(code_for($add['secret']));
t('commit totp add accepts the right code', ($r['ok'] ?? false) === true);

$sec = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('totp add wrote the secret',           $sec['users']['onlypasskey']['secret'] === $add['secret']);
t('totp add stored the step of its code', $sec['users']['onlypasskey']['last_step'] === $stepAdd);
unset($_SESSION['aegis_mfa']);
$v = aegis_mfa_verify_submission('onlypasskey', code_for($add['secret']));
t('the code that added the authenticator is refused at the gate', ($v['ok'] ?? true) === false);
aegis_mfa_clear_failures((string)($_SERVER['REMOTE_ADDR'] ?? ''));
aegis_mfa_unlock_account('onlypasskey');
t('totp add kept the existing passkey',  count($sec['users']['onlypasskey']['passkeys']) === 1);
t('totp add did not touch backup codes', $sec['users']['onlypasskey']['backup_codes_used'] === [0]);
t('totp add state cleared after commit', aegis_mfa_totp_add_state() === null);

aegis_mfa_begin_totp_add('onlypasskey');
aegis_mfa_cancel_totp_add();
t('cancel totp add clears session state', aegis_mfa_totp_add_state() === null);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', ['webauthn_rp_origin' => 'https://tower.example.com']);
aegis_mfa_config(true);
$_SERVER['HTTP_HOST'] = 'tower.example.com';
unset($_SERVER['HTTPS']);
t('proxy: plain http seen without the flag', aegis_mfa_webauthn_current_origin() === 'http://tower.example.com');
t('proxy: not available without the flag',   aegis_mfa_webauthn_available() === false);

t('proxy: set assume_https', aegis_mfa_set_webauthn_address('https://tower.example.com', true) === true);
t('proxy: origin now https with the flag', aegis_mfa_webauthn_current_origin() === 'https://tower.example.com');
t('proxy: available with the flag',        aegis_mfa_webauthn_available() === true);

foreach (['tower.example.com:443' => true, 'Tower.Example.com:443' => true, 'tower.example.com:8443' => false] as $host => $want) {
    $_SERVER['HTTP_HOST'] = $host;
    t("proxy: a host header of $host " . ($want ? 'is' : 'is not') . ' the passkey address', aegis_mfa_webauthn_available() === $want);
}
$_SERVER['HTTP_HOST'] = 'tower.example.com';

t('proxy: unset assume_https', aegis_mfa_set_webauthn_address('https://tower.example.com', false) === true);
t('proxy: back to http once cleared', aegis_mfa_webauthn_current_origin() === 'http://tower.example.com');

$_SERVER['HTTPS'] = 'on';
t('real https unaffected by the flag', aegis_mfa_webauthn_current_origin() === 'https://tower.example.com');
unset($_SERVER['HTTPS'], $_SERVER['HTTP_HOST']);

unset($_SESSION['aegis_mfa_form']);
$ticket = aegis_mfa_form_ticket();
t('form ticket: 32 hex characters', (bool)preg_match('/^[0-9a-f]{32}$/', $ticket));
t('form ticket: a page load does not change it', aegis_mfa_form_ticket() === $ticket);
t('form ticket: a wrong one is refused', aegis_mfa_form_ticket_use(strrev($ticket)) === false);
t('form ticket: and the page gets a new one', aegis_mfa_form_ticket() !== $ticket);
$ticket = aegis_mfa_form_ticket();
t('form ticket: accepted once', aegis_mfa_form_ticket_use($ticket) === true);
t('form ticket: the same form sent again is refused', aegis_mfa_form_ticket_use($ticket) === false);
t('form ticket: none sent is refused', aegis_mfa_form_ticket_use('') === false);
$_SESSION['aegis_mfa_form'] = ['x'];
t('form ticket: a malformed stored value is refused and replaced', aegis_mfa_form_ticket_use('x') === false
    && (bool)preg_match('/^[0-9a-f]{32}$/', aegis_mfa_form_ticket()));

$cfgFile = AEGIS_MFA_FLASH_DIR . '/config.json';
$cfgWas  = file_get_contents($cfgFile);
touch($cfgFile, 1000);
clearstatcache();
aegis_mfa_save_failed('');
foreach (['https://user:pw@tower.example.com', 'http://tower.example.com', 'https://tower.example.com/x', 'https://tower.example.com:99999'] as $bad) {
    t('address refused: ' . $bad, aegis_mfa_set_webauthn_address($bad, true) === false && aegis_mfa_save_failed() === '');
}
clearstatcache();
t('a refused address leaves config.json alone', file_get_contents($cfgFile) === $cfgWas && filemtime($cfgFile) === 1000);
$pair = function () {
    $c = aegis_mfa_config(true);
    return [$c['webauthn_rp_origin'], $c['webauthn_assume_https']];
};
t('a good address is saved, with the proxy box', aegis_mfa_set_webauthn_address(' HTTPS://Nas.Example.com:8443 ', true) === true
    && $pair() === ['https://nas.example.com:8443', true]);
mkdir($cfgFile . '.tmp');
t('an address that cannot be saved keeps the old one and the old box', aegis_mfa_set_webauthn_address('https://other.example.com', false) === false
    && $pair() === ['https://nas.example.com:8443', true] && aegis_mfa_save_failed() === 'config.json');
rmdir($cfgFile . '.tmp');
t('the default port is dropped', aegis_mfa_set_webauthn_address('https://nas.example.com:443', false) === true
    && $pair() === ['https://nas.example.com', false]);
t('an empty address clears it', aegis_mfa_set_webauthn_address('  ', false) === true && $pair() === ['', false]
    && aegis_mfa_webauthn_configured() === false);

echo "\nenroll.test.php: {$pass} passed, {$fail} failed\n";
exit($fail === 0 ? 0 : 1);
