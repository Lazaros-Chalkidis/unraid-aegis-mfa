<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/strict.php';

if (($argv[1] ?? '') === 'worker') {
    define('AEGIS_MFA_FLASH_DIR', $argv[2]);
    define('AEGIS_MFA_STATE_DIR', $argv[2]);
    require __DIR__ . '/../source/include/AegisMfaHelpers.php';
    $n = (int)$argv[3];
    for ($i = 0; $i < $n; $i++) {
        aegis_mfa_update_json($argv[2] . '/counter.json',
            function ($d) { $d['n'] = ($d['n'] ?? 0) + 1; return $d; });
    }
    exit(0);
}

if (($argv[1] ?? '') === 'writer') {
    define('AEGIS_MFA_FLASH_DIR', $argv[2]);
    define('AEGIS_MFA_STATE_DIR', $argv[2] . '/state');
    require __DIR__ . '/../source/include/AegisMfaHelpers.php';
    for ($i = 1; $i <= (int)$argv[3]; $i++) {
        aegis_mfa_write_json($argv[2] . '/big.json', ['n' => $i, 'pad' => str_repeat('x', 200000)]);
    }
    touch($argv[2] . '/done');
    exit(0);
}

if (($argv[1] ?? '') === 'flush') {
    define('AEGIS_MFA_FLASH_DIR', $argv[2] . '/flash');
    define('AEGIS_MFA_STATE_DIR', $argv[2] . '/state');
    require __DIR__ . '/../source/include/AegisMfaHelpers.php';
    echo "ready\n";
    aegis_mfa_flush_lockout_history();
    echo "done\n";
    exit(0);
}

$work = work_dir('helpers');
define('AEGIS_MFA_FLASH_DIR', $work . '/flash');
define('AEGIS_MFA_STATE_DIR', $work . '/state');
define('AEGIS_MFA_NOTIFY_BIN', $work . '/notify');
define('AEGIS_MFA_SESSION_DIR', $work);
ini_set('session.save_path', $work);

require __DIR__ . '/../source/include/AegisMfaHelpers.php';

$pass = 0; $fail = 0;
function t(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; return; }
    $fail++;
    echo "FAIL  $name\n";
}

$f = AEGIS_MFA_FLASH_DIR . '/t.json';
t('read missing',      aegis_mfa_read_json($f) === null);
t('write ok',          aegis_mfa_write_json($f, ['a' => 1]) === true);
t('read back',         aegis_mfa_read_json($f) === ['a' => 1]);
t('update ok',         aegis_mfa_update_json($f, function ($d) { $d['a']++; return $d; }) === true);
t('update applied',    aegis_mfa_read_json($f)['a'] === 2);
t('no temp file left', !file_exists($f . '.tmp'));

touch($f, 1000);
clearstatcache();
$ino = fileinode($f);
t('unchanged update reports ok', aegis_mfa_update_json($f, function ($d) { return $d; }) === true);
t('unchanged write reports ok',  aegis_mfa_write_json($f, ['a' => 2]) === true);
clearstatcache();
t('unchanged content is not rewritten', filemtime($f) === 1000 && fileinode($f) === $ino);
aegis_mfa_write_json($f, ['a' => 3]);
clearstatcache();
t('changed content swaps in a new file', filemtime($f) !== 1000 && fileinode($f) !== $ino
    && aegis_mfa_read_json($f) === ['a' => 3]);

file_put_contents($f, '{broken json');
t('read corrupt',      aegis_mfa_read_json($f) === null);
$ran = false;
aegis_mfa_save_failed('');
t('update refuses an unreadable flash file', aegis_mfa_update_json($f,
    function ($d) use (&$ran) { $ran = true; $d['x'] = 9; return $d; }) === false);
t('refused update never ran',     $ran === false);
t('refused update left the file', file_get_contents($f) === '{broken json' && !file_exists($f . '.tmp'));
t('refusal names the file',       aegis_mfa_save_failed() === 't.json');
foreach (['"text"', '7', 'null', 'true', '{"a":1} trailing'] as $odd) {
    file_put_contents($f, $odd);
    t("update refuses content that is not a json object: $odd", aegis_mfa_update_json($f,
        function ($d) { $d['x'] = 9; return $d; }) === false && file_get_contents($f) === $odd);
}
t('write replaces an unreadable file', aegis_mfa_write_json($f, ['x' => 9]) === true
    && aegis_mfa_read_json($f) === ['x' => 9]);
file_put_contents($f, " \n");
t('empty file counts as new', aegis_mfa_update_json($f, function ($d) { $d['y'] = 1; return $d; }) === true
    && aegis_mfa_read_json($f) === ['y' => 1]);
aegis_mfa_save_failed('');
t('no failure reported after good writes', aegis_mfa_update_json($f, function ($d) { return $d; }) === true
    && aegis_mfa_save_failed() === '');
clearstatcache();
$ino = fileinode($f);
t('an update the caller backs out of reports false', aegis_mfa_update_json($f, function ($d) { return null; }) === false);
clearstatcache();
t('backing out is not a failed save', aegis_mfa_save_failed() === '' && fileinode($f) === $ino
    && aegis_mfa_read_json($f) === ['y' => 1]);

$sf = AEGIS_MFA_STATE_DIR . '/s.json';
file_put_contents($sf, '{broken json');
t('state file heals', aegis_mfa_update_json($sf, function ($d) { $d['x'] = 9; return $d; }) === true
    && aegis_mfa_read_json($sf) === ['x' => 9]);
file_put_contents($sf, '{broken json');
t('state file heals without a change too', aegis_mfa_update_json($sf, function ($d) { return $d; }) === true
    && aegis_mfa_read_json($sf) === []);
unlink($sf);

t('write bad dir',     aegis_mfa_write_json('/proc/nope/x.json', ['a' => 1]) === false);
mkdir(AEGIS_MFA_FLASH_DIR . '/d.json');
t('failed swap leaves no temp file', aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/d.json', ['a' => 1]) === false
    && !file_exists(AEGIS_MFA_FLASH_DIR . '/d.json.tmp'));
rmdir(AEGIS_MFA_FLASH_DIR . '/d.json');
$perm = fileperms($f) & 0777;
t('mode 0600',         $perm === 0600);
aegis_mfa_write_json($f, ['z' => 1], 0640);
clearstatcache();
t('mode follows the caller', (fileperms($f) & 0777) === 0640);

$cdir = $work . '/conc';
@mkdir($cdir, 0700, true);
$cmd = PHP_BINARY . ' ' . escapeshellarg(__FILE__) . ' worker ' . escapeshellarg($cdir) . ' 200';
$p1 = popen($cmd, 'r');
$p2 = popen($cmd, 'r');
pclose($p1);
pclose($p2);
$counter = aegis_mfa_read_json($cdir . '/counter.json');
t('flock no lost updates (400)', ($counter['n'] ?? 0) === 400);

$bdir = $work . '/big';
@mkdir($bdir, 0700, true);
$w = popen(PHP_BINARY . ' ' . escapeshellarg(__FILE__) . ' writer ' . escapeshellarg($bdir) . ' 150', 'r');
$reads = 0; $torn = 0;
while (!is_file($bdir . '/done')) {
    if (!is_file($bdir . '/big.json')) { usleep(1000); continue; }
    $d = aegis_mfa_read_json($bdir . '/big.json');
    $reads++;
    if (!is_array($d) || strlen((string)($d['pad'] ?? '')) !== 200000) $torn++;
}
pclose($w);
t('a reader never sees a half-written file', $reads > 0 && $torn === 0
    && (aegis_mfa_read_json($bdir . '/big.json')['n'] ?? 0) === 150);

$cfg = aegis_mfa_config(true);
t('cfg default disabled',  $cfg['enabled'] === false);
t('cfg default lockout',   $cfg['lockout']['threshold'] === 5);
t('cfg default grace',     $cfg['grace_period_days'] === 2);
t('cfg default history',   $cfg['lockout_history'] === true);

$shipped = json_decode((string)@file_get_contents(__DIR__ . '/../source/config.default.json'), true);
t('shipped grace matches',   ($shipped['grace_period_days'] ?? null) === $cfg['grace_period_days']);
t('shipped history matches', ($shipped['lockout_history'] ?? null) === $cfg['lockout_history']);
t('shipped lockout matches', ($shipped['lockout'] ?? null) === $cfg['lockout']);
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'lockout' => ['threshold' => 3]]);
$cfg = aegis_mfa_config(true);
t('cfg file enabled',      $cfg['enabled'] === true);
t('cfg partial merge',     $cfg['lockout']['threshold'] === 3);
t('cfg merge keeps rest',  $cfg['lockout']['window_seconds'] === 300);
t('cfg trust_lan array',   $cfg['trust_lan'] === []);
t('enabled true',          aegis_mfa_enabled() === true);
touch(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');
t('DISABLE.flag wins',     aegis_mfa_enabled() === false);
unlink(AEGIS_MFA_FLASH_DIR . '/DISABLE.flag');
t('flag removed',          aegis_mfa_enabled() === true);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'enforce_after' => 1000]);
aegis_mfa_config(true);
t('dry-run before',        aegis_mfa_enforcing(999) === false);
t('enforcing at',          aegis_mfa_enforcing(1000) === true);
t('enforcing after',       aegis_mfa_enforcing(2000) === true);

t('v4 in /24',        aegis_mfa_cidr_match('10.0.0.5', '10.0.0.0/24') === true);
t('v4 out /24',       aegis_mfa_cidr_match('10.0.1.5', '10.0.0.0/24') === false);
t('v4 edge .255',     aegis_mfa_cidr_match('10.0.0.255', '10.0.0.0/24') === true);
t('v4 /32 hit',       aegis_mfa_cidr_match('10.0.0.4', '10.0.0.4/32') === true);
t('v4 /32 miss',      aegis_mfa_cidr_match('10.0.0.5', '10.0.0.4/32') === false);
t('v4 /25 low',       aegis_mfa_cidr_match('192.168.1.127', '192.168.1.0/25') === true);
t('v4 /25 high',      aegis_mfa_cidr_match('192.168.1.128', '192.168.1.0/25') === false);
t('v4 /31 pair',      aegis_mfa_cidr_match('192.168.1.1', '192.168.1.0/31') === true);
t('v4 /0 all',        aegis_mfa_cidr_match('8.8.8.8', '0.0.0.0/0') === true);
t('v4 bare hit',      aegis_mfa_cidr_match('10.0.0.4', '10.0.0.4') === true);
t('v4 bare miss',     aegis_mfa_cidr_match('10.0.0.5', '10.0.0.4') === false);
t('v6 loop /128',     aegis_mfa_cidr_match('::1', '::1/128') === true);
t('v6 expanded',      aegis_mfa_cidr_match('0:0:0:0:0:0:0:1', '::1/128') === true);
t('v6 /64 in',        aegis_mfa_cidr_match('fd00::abcd', 'fd00::/64') === true);
t('v6 /64 out',       aegis_mfa_cidr_match('fd00:0:0:1::1', 'fd00::/64') === false);
t('v6 /0 all',        aegis_mfa_cidr_match('2001:db8::1', '::/0') === true);
t('family mismatch',  aegis_mfa_cidr_match('10.0.0.1', '::1/128') === false);
t('family mismatch2', aegis_mfa_cidr_match('::1', '10.0.0.0/24') === false);
t('bad ip',           aegis_mfa_cidr_match('banana', '10.0.0.0/24') === false);
t('bad cidr',         aegis_mfa_cidr_match('10.0.0.1', 'banana/24') === false);
t('bad bits',         aegis_mfa_cidr_match('10.0.0.1', '10.0.0.0/xx') === false);
t('bits too big',     aegis_mfa_cidr_match('10.0.0.1', '10.0.0.0/33') === false);

t('trusted hit',   aegis_mfa_ip_trusted('10.0.0.9', ['192.168.0.0/16', '10.0.0.0/24']) === true);
t('trusted miss',  aegis_mfa_ip_trusted('8.8.8.8', ['192.168.0.0/16', '10.0.0.0/24']) === false);
t('trusted empty', aegis_mfa_ip_trusted('10.0.0.9', []) === false);
t('trusted junk',  aegis_mfa_ip_trusted('10.0.0.9', [42, null, '10.0.0.0/24']) === true);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', ['enabled' => true]);
aegis_mfa_config(true);
$_SERVER['REMOTE_ADDR'] = '203.0.113.7';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.1, 10.0.0.1';
t('xff ignored by default', aegis_mfa_client_ip() === '203.0.113.7');
foreach (['a string instead of a list' => '203.0.113.7', 'entries that are not addresses' => [42, null, ['203.0.113.7']]] as $name => $bad) {
    aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json', ['enabled' => true, 'trusted_proxies' => $bad]);
    aegis_mfa_config(true);
    t("trusted_proxies with $name is not honoured", aegis_mfa_client_ip() === '203.0.113.7');
}
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'trusted_proxies' => ['203.0.113.7', '203.0.113.8', 'fd00::8'], 'trust_lan' => ['10.0.0.0/24']]);
aegis_mfa_config(true);
foreach ([
    'one hop'                                    => ['198.51.100.1', '198.51.100.1'],
    'the hop the proxy added wins'               => ['10.0.0.5, 198.51.100.1', '198.51.100.1'],
    'no space after the comma'                   => ['10.0.0.5,198.51.100.1', '198.51.100.1'],
    'a second proxy in the chain is skipped'     => ['198.51.100.1, 203.0.113.8', '198.51.100.1'],
    'a claim in front of a proxy chain is ignored' => ['10.0.0.5, 198.51.100.1, 203.0.113.8', '198.51.100.1'],
    'ipv6 client'                                => ['2001:db8::1', '2001:db8::1'],
    'ipv6 proxy in the chain'                    => ['2001:db8::1, fd00::8', '2001:db8::1'],
    'only proxies in the header'                 => ['203.0.113.8', '203.0.113.7'],
    'junk'                                       => ['not-an-ip', '203.0.113.7'],
    'junk as the last hop'                       => ['198.51.100.1, unknown', '203.0.113.7'],
    'junk behind a proxy hop'                    => ['unknown, 203.0.113.8', '203.0.113.7'],
    'a port on the hop'                          => ['198.51.100.1:4711', '203.0.113.7'],
    'empty header'                               => ['', '203.0.113.7'],
    'trailing comma'                             => ['198.51.100.1,', '203.0.113.7'],
] as $name => [$xff, $want]) {
    $_SERVER['HTTP_X_FORWARDED_FOR'] = $xff;
    t("xff behind a proxy, $name", aegis_mfa_client_ip() === $want);
}
$_SERVER['HTTP_X_FORWARDED_FOR'] = '10.0.0.5, 198.51.100.1';
t('a claimed trusted address does not make the client trusted', aegis_mfa_ip_trusted(aegis_mfa_client_ip()) === false);
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.1, 10.0.0.5';
t('a trusted address reported by the proxy does', aegis_mfa_ip_trusted(aegis_mfa_client_ip()) === true);
unset($_SERVER['HTTP_X_FORWARDED_FOR']);
t('xff missing behind a proxy', aegis_mfa_client_ip() === '203.0.113.7');
$_SERVER['REMOTE_ADDR'] = '10.0.0.99';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.1';
t('xff from non-proxy ignored', aegis_mfa_client_ip() === '10.0.0.99');
unset($_SERVER['HTTP_X_FORWARDED_FOR']);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'trusted_proxies' => ['10.0.0.2', 'fd00::8'], 'trust_lan' => ['10.0.0.0/24', 'fd00::/64']]);
aegis_mfa_config(true);
t('a listed proxy inside a trusted network is not a trusted client', aegis_mfa_ip_trusted('10.0.0.2') === false
    && aegis_mfa_ip_trusted('fd00::8') === false);
t('its neighbours still are', aegis_mfa_ip_trusted('10.0.0.3') === true && aegis_mfa_ip_trusted('fd00::9') === true);
$_SERVER['REMOTE_ADDR'] = '10.0.0.2';
foreach (['no header' => null, 'an empty header' => '', 'junk in it' => 'unknown', 'only proxies in it' => 'fd00::8, 10.0.0.2'] as $name => $hdr) {
    unset($_SERVER['HTTP_X_FORWARDED_FOR']);
    if ($hdr !== null) $_SERVER['HTTP_X_FORWARDED_FOR'] = $hdr;
    t("a request from that proxy with $name is not trusted", aegis_mfa_client_ip() === '10.0.0.2'
        && aegis_mfa_ip_trusted(aegis_mfa_client_ip()) === false);
}
$_SERVER['HTTP_X_FORWARDED_FOR'] = '10.0.0.5';
t('a trusted client behind that proxy still is', aegis_mfa_ip_trusted(aegis_mfa_client_ip()) === true);
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.9';
t('an outside client behind that proxy is not', aegis_mfa_ip_trusted(aegis_mfa_client_ip()) === false);
unset($_SERVER['HTTP_X_FORWARDED_FOR']);
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'trusted_proxies' => ['203.0.113.7', '203.0.113.8', 'fd00::8'], 'trust_lan' => ['10.0.0.0/24']]);
aegis_mfa_config(true);
$_SERVER['REMOTE_ADDR'] = '10.0.0.99';

t('session ensure',      aegis_mfa_session_ensure() === true);
t('session name',        aegis_mfa_session_name() === (ini_get('session.name') ?: 'PHPSESSID'));
t('no unraid session',   aegis_mfa_has_unraid_session() === false);
t('current user empty',  aegis_mfa_current_user() === '');
t('verified no session', aegis_mfa_session_verified() === false);
t('mark fails no user',  aegis_mfa_mark_verified() === false);

$_SESSION['unraid_login'] = time();
$_SESSION['unraid_user']  = 'root';
t('unraid session ok',   aegis_mfa_has_unraid_session() === true);
t('current user root',   aegis_mfa_current_user() === 'root');
t('not verified yet',    aegis_mfa_session_verified() === false);
t('mark verified',       aegis_mfa_mark_verified() === true);
t('verified now',        aegis_mfa_session_verified() === true);
t('namespace intact',    $_SESSION['aegis_mfa']['user'] === 'root');
t('unraid keys intact',  $_SESSION['unraid_user'] === 'root');

$_SESSION['unraid_user'] = 'lazaros';
t('switch invalidates',  aegis_mfa_session_verified() === false);
t('mark explicit user',  aegis_mfa_mark_verified('lazaros') === true);
t('verified as new',     aegis_mfa_session_verified() === true);

unset($_SESSION['aegis_mfa']);
$_SESSION['unraid_user'] = '';
t('nudge fails no user',  aegis_mfa_mark_nudged() === false);
$_SESSION['unraid_user'] = 'root';
t('not nudged yet',       aegis_mfa_session_nudged() === false);
t('mark nudged',          aegis_mfa_mark_nudged() === true);
t('nudged now',           aegis_mfa_session_nudged() === true);
t('nudge not verified',   aegis_mfa_session_verified() === false);

t('verify after nudge',   aegis_mfa_mark_verified('root') === true);
t('re-nudge keeps verify', aegis_mfa_mark_nudged('root') === true
                           && aegis_mfa_session_verified() === true
                           && aegis_mfa_session_nudged() === true);

$_SESSION['unraid_user'] = 'lazaros';
t('switch drops nudge',   aegis_mfa_session_nudged() === false);
t('nudge fresh user',     aegis_mfa_mark_nudged('lazaros') === true
                           && aegis_mfa_session_nudged() === true
                           && aegis_mfa_session_verified() === false);

$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'document';
unset($_SERVER['HTTP_ACCEPT']);
t('nav: get document',     aegis_mfa_request_is_navigation() === true);
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'empty';
t('nav: xhr not nav',      aegis_mfa_request_is_navigation() === false);
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'iframe';
t('nav: iframe not nav',   aegis_mfa_request_is_navigation() === false);
unset($_SERVER['HTTP_SEC_FETCH_DEST']);
$_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml;q=0.9';
t('nav: legacy html get',  aegis_mfa_request_is_navigation() === true);
$_SERVER['HTTP_ACCEPT'] = 'application/json';
t('nav: legacy json get',  aegis_mfa_request_is_navigation() === false);
unset($_SERVER['HTTP_ACCEPT']);
t('nav: bare get not nav', aegis_mfa_request_is_navigation() === false);
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['HTTP_SEC_FETCH_DEST'] = 'document';
t('nav: post not nav',     aegis_mfa_request_is_navigation() === false);
unset($_SERVER['REQUEST_METHOD'], $_SERVER['HTTP_SEC_FETCH_DEST']);

$sec = [
    'version' => 1,
    'users' => [
        'root'    => ['status' => 'enrolled', 'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'last_step' => 100],
        'media'   => ['status' => 'pending', 'grace_until' => 2000],
        'backup'  => ['status' => 'pending', 'grace_until' => 500],
        'nograce' => ['status' => 'pending'],
        'weird'   => ['status' => 'banana'],
    ],
];
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', $sec);

t('status enrolled',       aegis_mfa_user_status('root', 1000) === 'enrolled');
t('status pending',        aegis_mfa_user_status('media', 1000) === 'pending');
t('status grace expired',  aegis_mfa_user_status('backup', 1000) === 'locked');
t('status no grace set',   aegis_mfa_user_status('nograce', 1000) === 'pending');
t('status unknown user',   aegis_mfa_user_status('ghost', 1000) === 'none');
t('status bad value',      aegis_mfa_user_status('weird', 1000) === 'none');

t('secret found',          aegis_mfa_get_secret('root') === 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
t('secret missing',        aegis_mfa_get_secret('media') === null);
t('secret unknown',        aegis_mfa_get_secret('ghost') === null);

t('last step read',        aegis_mfa_get_last_step('root') === 100);
t('last step default',     aegis_mfa_get_last_step('media') === 0);
t('last step advance',     aegis_mfa_set_last_step('root', 150) === true);
t('last step advanced',    aegis_mfa_get_last_step('root') === 150);
t('last step replay false', aegis_mfa_set_last_step('root', 150) === false);
t('last step regress false', aegis_mfa_set_last_step('root', 120) === false);
t('last step no regress',  aegis_mfa_get_last_step('root') === 150);
t('last step ghost false', aegis_mfa_set_last_step('ghost', 99) === false);
$ghost = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json')['users']['ghost'] ?? null;
t('last step ghost noop',  $ghost === null);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'lockout' => ['threshold' => 3, 'window_seconds' => 100, 'lock_seconds' => 60]]);
aegis_mfa_config(true);

$ip = '203.0.113.42';
t('not locked initially',  aegis_mfa_is_locked($ip, 1000) === false);
t('fail 1 remaining 2',    aegis_mfa_record_failure($ip, 'root', 1000) === 2);
t('fail 2 remaining 1',    aegis_mfa_record_failure($ip, 'root', 1010) === 1);
t('still not locked',      aegis_mfa_is_locked($ip, 1010) === false);
t('fail 3 locks',          aegis_mfa_record_failure($ip, 'root', 1020) === 0);
t('locked now',            aegis_mfa_is_locked($ip, 1020) === true);
t('locked within period',  aegis_mfa_is_locked($ip, 1079) === true);
t('unlocks after period',  aegis_mfa_is_locked($ip, 1081) === false);

$ip2 = '198.51.100.7';
aegis_mfa_record_failure($ip2, 'media', 1000);
aegis_mfa_record_failure($ip2, 'media', 1010);
t('window resets count',   aegis_mfa_record_failure($ip2, 'media', 1200) === 2);

aegis_mfa_clear_failures($ip);
t('cleared unlocks',       aegis_mfa_is_locked($ip, 1020) === false);

aegis_mfa_record_failure('192.0.2.1', 'x', 1000);
aegis_mfa_record_failure('192.0.2.2', 'x', 5000);
for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('192.0.2.3', 'x', 5000);
aegis_mfa_prune_lockouts(5050);
$d = aegis_mfa_read_json(aegis_mfa_lockout_path());
t('prune drops stale',     !isset($d['failures']['192.0.2.1']));
t('prune keeps fresh',     isset($d['failures']['192.0.2.2']));
t('prune keeps locked',    isset($d['failures']['192.0.2.3']));

aegis_mfa_write_json(aegis_mfa_lockout_path(), []);
$day = 1_800_000_000;
aegis_mfa_record_failure('10.0.0.3', 'root', $day);
aegis_mfa_record_failure('10.0.0.3', 'root', $day + 20);
t('day counts failures',       aegis_mfa_failures_today($day + 30) === 2);
aegis_mfa_clear_failures('10.0.0.3');
t('day survives a success',    aegis_mfa_failures_today($day + 40) === 2);
aegis_mfa_record_failure('10.0.0.9', 'root', $day + 60);
aegis_mfa_prune_lockouts($day + 60 + 500);
t('day survives the prune',    aegis_mfa_failures_today($day + 60 + 501) === 3);
t('day reads zero tomorrow',   aegis_mfa_failures_today($day + 86400) === 0);
aegis_mfa_record_failure('10.0.0.9', 'root', $day + 86400);
t('day restarts on a new date', aegis_mfa_failures_today($day + 86400) === 1);
t('no day key reads zero',     (aegis_mfa_write_json(aegis_mfa_lockout_path(), ['failures' => []]) && aegis_mfa_failures_today($day) === 0));

$fixture = function (string $db): array {
    if ($db === 'passwd') return [
        'root:x:0:0::/root:/bin/bash',
        'bin:x:1:1:bin:/bin:/sbin/nologin',
        'nobody:x:99:99:nobody:/:/sbin/nologin',
        'lazaros:x:1000:100::/home/lazaros:/bin/bash',
        'media:x:1001:100::/home/media:/bin/false',
        'locked:x:1002:100::/home/locked:/bin/false',
        'nopass:x:1003:100::/home/nopass:/bin/false',
    ];
    if ($db === 'shadow') return [
        'root:$6$abc$realhashROOT:19000:0:99999:7:::',
        'bin:*:19000:0:99999:7:::',
        'nobody:!:19000:0:99999:7:::',
        'lazaros:$6$def$realhashLAZ:19000:0:99999:7:::',
        'media:$6$ghi$realhashMED:19000:0:99999:7:::',
        'locked:!$6$x$stillLocked:19000:0:99999:7:::',
        'nopass::19000:0:99999:7:::',
    ];
    return [];
};

$users = aegis_mfa_unraid_users($fixture);
sort($users);
t('enum includes root',    in_array('root', $users, true));
t('enum includes web u1',  in_array('lazaros', $users, true));
t('enum includes web u2',  in_array('media', $users, true));
t('enum excludes system',  !in_array('bin', $users, true) && !in_array('nobody', $users, true));
t('enum excludes locked',  !in_array('locked', $users, true));
t('enum excludes nopass',  !in_array('nopass', $users, true));
t('enum exact set',        $users === ['lazaros', 'media', 'root']);

@unlink(AEGIS_MFA_FLASH_DIR . '/secrets.json');
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'grace_period_days' => 7]);
aegis_mfa_config(true);
$r = aegis_mfa_sync_users($fixture, 1000);
sort($r['added']);
t('sync adds all',         $r['added'] === ['lazaros', 'media', 'root']);
t('sync removes none',     $r['removed'] === []);
t('sync reports live',     ($r['live'] ?? 0) === 3);
t('sync root pending',     aegis_mfa_user_status('root', 1000) === 'pending');
$secNow = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
t('sync grace set',        $secNow['users']['root']['grace_until'] === 1000 + 7 * 86400);

$SECRETS = AEGIS_MFA_FLASH_DIR . '/secrets.json';
touch($SECRETS, 1000);
clearstatcache();
$ino = fileinode($SECRETS);
$r2 = aegis_mfa_sync_users($fixture, 2000);
t('sync idempotent',       $r2['added'] === [] && $r2['removed'] === []);
clearstatcache();
t('sync with nothing new leaves the file alone', filemtime($SECRETS) === 1000 && fileinode($SECRETS) === $ino);
$good = (string)file_get_contents($SECRETS);
file_put_contents($SECRETS, substr($good, 0, 40));
aegis_mfa_save_failed('');
$rb = aegis_mfa_sync_users($fixture, 2500);
t('sync does not replace a cut-off file', file_get_contents($SECRETS) === substr($good, 0, 40)
    && $rb['added'] === [] && aegis_mfa_save_failed() === 'secrets.json');
t('cut-off file reads as no account',     aegis_mfa_user_status('root', 2500) === 'none');
t('stored json: unreadable',              aegis_mfa_stored_json($SECRETS) === null);
t('stored json: missing is empty',        aegis_mfa_stored_json(AEGIS_MFA_FLASH_DIR . '/nope.json') === []);
file_put_contents($SECRETS, $good);
t('stored json: readable',                is_array(aegis_mfa_stored_json($SECRETS)['users'] ?? null));

aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', function ($s) {
    $s['users']['root'] = ['status' => 'enrolled', 'secret' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'];
    return $s;
});
aegis_mfa_sync_users($fixture, 3000);
t('sync keeps enrolled',   aegis_mfa_user_status('root', 3000) === 'enrolled');

$smaller = function (string $db) use ($fixture): array {
    return array_values(array_filter($fixture($db), fn($l) => strpos($l, 'media:') !== 0));
};
$r3 = aegis_mfa_sync_users($smaller, 4000);
t('sync drops removed',    $r3['removed'] === ['media']);
t('removed user gone',     aegis_mfa_user_status('media', 4000) === 'none');
t('other users survive',   aegis_mfa_user_status('root', 4000) === 'enrolled');

$keepSync = (string)file_get_contents($SECRETS);
$SYNCCFG  = AEGIS_MFA_FLASH_DIR . '/config.json';
$onOff = function (bool $on) use ($SYNCCFG) {
    aegis_mfa_write_json($SYNCCFG, ['enabled' => $on, 'grace_period_days' => 7]);
    aegis_mfa_config(true);
};
$rec = function (string $u) use ($SECRETS) { return aegis_mfa_read_json($SECRETS)['users'][$u] ?? null; };
aegis_mfa_write_json($SECRETS, ['version' => 1, 'users' => ['lazaros' => ['seen_at' => 900], 'media' => ['status' => 'pending', 'grace_until' => 5000]]]);
$onOff(false);
$ro = aegis_mfa_sync_users($fixture, 1000);
sort($ro['added']);
t('sync while off lists the accounts', $ro['added'] === ['lazaros', 'root'] && $rec('root') === ['status' => 'pending', 'grace_until' => 0]
    && $rec('lazaros') === ['seen_at' => 900, 'status' => 'pending', 'grace_until' => 0]);
t('sync while off starts no countdown', aegis_mfa_user_status('root', 1000 + 365 * 86400) === 'pending');
t('sync while off leaves a date that is set', $rec('media')['grace_until'] === 5000);
touch($SECRETS, 1000);
clearstatcache();
t('a second sync while off changes nothing', aegis_mfa_sync_users($fixture, 2000)['added'] === [] && filemtime($SECRETS) === 1000);
$onOff(true);
$ro = aegis_mfa_sync_users($fixture, 3000);
t('the first sync with MFA on starts it', $ro['added'] === [] && $rec('root')['grace_until'] === 3000 + 7 * 86400
    && $rec('lazaros')['grace_until'] === 3000 + 7 * 86400 && $rec('media')['grace_until'] === 5000);
aegis_mfa_sync_users($fixture, 4000);
t('and the next one does not move it', $rec('root')['grace_until'] === 3000 + 7 * 86400);
aegis_mfa_write_json($SECRETS, ['version' => 1, 'users' => ['root' => ['status' => 'pending', 'grace_until' => 0]]]);
aegis_mfa_write_json($SYNCCFG, ['enabled' => true, 'grace_period_days' => 0]);
aegis_mfa_config(true);
aegis_mfa_sync_users($fixture, 3000);
t('zero days is still a date', $rec('root')['grace_until'] === 3000 && aegis_mfa_user_status('root', 3001) === 'locked');
$onOff(false);
t('nobody is locked while MFA is off', aegis_mfa_user_status('root', 3001) === 'pending');
$onOff(true);
$kept = ['status' => 'enrolled', 'secret' => 'S'];
aegis_mfa_write_json($SECRETS, ['version' => 1, 'users' => ['root' => $kept, 'lazaros' => ['status' => 'pending', 'grace_until' => 500, 'seen_at' => 7],
    'media' => ['status' => 'pending', 'grace_until' => 9000]]]);
aegis_mfa_sync_users($fixture, 6000);
t('a plain sync moves no date, passed or not', $rec('lazaros')['grace_until'] === 500 && $rec('media')['grace_until'] === 9000);
aegis_mfa_sync_users($fixture, 6000, true);
t('a restart gives every pending account its days again', $rec('lazaros') === ['status' => 'pending', 'grace_until' => 6000 + 7 * 86400, 'seen_at' => 7]
    && $rec('media')['grace_until'] === 6000 + 7 * 86400);
t('and leaves an enrolled one alone', $rec('root') === $kept);
file_put_contents($SECRETS, $keepSync);

$empty = function (string $db): array { return []; };
$syncBefore = aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json');
$rg = aegis_mfa_sync_users($empty, 5000);
t('sync empty read skipped',   ($rg['skipped'] ?? '') === 'no_live_users');
t('sync empty removed none',   $rg['removed'] === [] && $rg['added'] === []);
t('sync empty file untouched', aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json') === $syncBefore);
t('sync empty root survives',  aegis_mfa_user_status('root', 5000) === 'enrolled');

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'root'  => ['status' => 'enrolled', 'secret' => 'S', 'backup_codes' => ['a'], 'backup_codes_used' => []],
    'ghost' => ['status' => 'pending', 'grace_until' => 9999999999],
]]);
$listNoRoot = function (string $db): array {

    if ($db === 'shadow') return ['alice:$6$x'];
    if ($db === 'passwd') return ['alice:x:1000:1000::/home/alice:/bin/bash'];
    return [];
};
$rr = aegis_mfa_sync_users($listNoRoot, 6000);
t('no-root list skips removals', ($rr['skipped'] ?? '') === 'no_root_in_list');
t('no-root list keeps enrolled root', aegis_mfa_user_status('root', 6000) === 'enrolled');
t('no-root list keeps pending ghost too', isset(aegis_mfa_read_json(AEGIS_MFA_FLASH_DIR . '/secrets.json')['users']['ghost']));
t('no-root list still adds alice', in_array('alice', $rr['added'], true));

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/secrets.json', ['version' => 1, 'users' => [
    'root'    => ['status' => 'enrolled', 'secret' => 'S', 'backup_codes' => ['a'], 'backup_codes_used' => []],
    'oldpend' => ['status' => 'pending', 'grace_until' => 9999999999],
    'oldenr'  => ['status' => 'enrolled', 'secret' => 'T', 'backup_codes' => ['b'], 'backup_codes_used' => []],
]]);
$rootOnly = function (string $db): array {
    if ($db === 'shadow') return ['root:$6$h'];
    if ($db === 'passwd') return ['root:x:0:0::/root:/bin/bash'];
    return [];
};
$rp = aegis_mfa_sync_users($rootOnly, 7000);
t('trusted list prunes stale pending', in_array('oldpend', $rp['removed'], true));
t('trusted list spares absent enrolled', aegis_mfa_user_status('oldenr', 7000) === 'enrolled');
t('trusted list reports kept', in_array('oldenr', $rp['kept'] ?? [], true));
t('trusted list keeps root', aegis_mfa_user_status('root', 7000) === 'enrolled');

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['lockout' => ['threshold' => 3, 'window_seconds' => 300, 'lock_seconds' => 900],
     'lockout_history' => true]);
aegis_mfa_config(true);
@unlink(aegis_mfa_lockout_path());
@unlink(aegis_mfa_history_path());

t('history default is on', aegis_mfa_config(true)['lockout_history'] === true);

for ($i = 0; $i < 2; $i++) aegis_mfa_record_failure('10.0.0.9', 'root', 1000);
t('no history below threshold', aegis_mfa_history_ram() === []);
aegis_mfa_record_failure('10.0.0.9', 'root', 1000);
$hr = aegis_mfa_history_ram();
t('lock writes one ram row', count($hr) === 1 && isset($hr['10.0.0.9']));
t('ram row keeps the account', ($hr['10.0.0.9']['username'] ?? '') === 'root');
t('lock does not touch the flash', !is_file(aegis_mfa_history_path()));

$hist = aegis_mfa_lockout_history(1000);
t('history reports remaining', $hist[0]['remaining'] === 900);
t('history reports the count', $hist[0]['count'] === 3);
t('history expires with the lock', aegis_mfa_lockout_history(9000)[0]['remaining'] === 0);

t('flush writes the snapshot', aegis_mfa_flush_lockout_history() === true);
t('snapshot landed on the flash', count(aegis_mfa_history_disk()) === 1);
t('second flush is a no-op', aegis_mfa_flush_lockout_history() === false);

for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.0.0.9', 'root', 5000);
t('relock updates the same row', count(aegis_mfa_history_ram()) === 1);
t('relock moves locked_at', aegis_mfa_history_ram()['10.0.0.9']['locked_at'] === 5000);
t('changed set flushes again', aegis_mfa_flush_lockout_history() === true);

aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    function ($c) { $c['lockout_history'] = false; return $c; });
aegis_mfa_config(true);
for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.0.0.11', 'root', 6000);
t('flush refused when off', aegis_mfa_flush_lockout_history() === false);
t('ram still records when off', count(aegis_mfa_history_ram()) === 2);
t('history visible when off', count(aegis_mfa_lockout_history(6000)) === 2);
aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    function ($c) { $c['lockout_history'] = true; return $c; });
aegis_mfa_config(true);

t('forget rejects junk', aegis_mfa_forget_lockout('not-an-ip') === false);
t('forget rejects a path', aegis_mfa_forget_lockout('../../etc/passwd') === false);
aegis_mfa_forget_lockout('10.0.0.11');
t('forget drops the row', !isset(aegis_mfa_history_ram()['10.0.0.11']));
t('forget clears the counter', !aegis_mfa_is_locked('10.0.0.11', 6000));

for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.0.0.12', 'root', 9000);
aegis_mfa_flush_lockout_history();
t('clear keeps a live lock', aegis_mfa_clear_lockout_history(9100) === 1);
$left = aegis_mfa_lockout_history(9100);
t('clear left the live row', count($left) === 1 && $left[0]['ip'] === '10.0.0.12');
t('clear pruned the flash copy', count(aegis_mfa_history_disk()) === 1);

$many = [];
for ($i = 0; $i < 130; $i++) $many["10.1.0.$i"] = ['locked_at' => 1000 + $i, 'locked_until' => 0];
$capped = aegis_mfa_history_trim($many);
t('cap holds at 100', count($capped) === 100);
t('cap keeps the newest', isset($capped['10.1.0.129']) && !isset($capped['10.1.0.0']));
t('trim sorts newest first', array_key_first($capped) === '10.1.0.129');

@unlink(aegis_mfa_lockout_path());
aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) {
    for ($i = 0; $i < aegis_mfa_failures_max(); $i++) {
        $d['failures']["10.2." . intdiv($i, 256) . "." . ($i % 256)] =
            ['count' => 1, 'first_at' => 100, 'last_at' => 100 + $i];
    }
    return $d;
});
aegis_mfa_record_failure('10.9.9.9', 'root', 99999);
$fl = aegis_mfa_read_json(aegis_mfa_lockout_path())['failures'];
t('failures capped', count($fl) === aegis_mfa_failures_max());
t('failures keep the newest', isset($fl['10.9.9.9']));
t('failures drop the oldest', !isset($fl['10.2.0.0']));

$fill = function (array $over) {
    @unlink(aegis_mfa_lockout_path());
    aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) use ($over) {
        for ($i = 0; $i < aegis_mfa_failures_max(); $i++) {
            $d['failures']["10.2." . intdiv($i, 256) . "." . ($i % 256)] =
                ['count' => 1, 'first_at' => 100, 'last_at' => 200 + $i] + $over;
        }
        return $d;
    });
};
$lockOldest = function (int $until) {
    aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) use ($until) {
        $d['failures']['10.2.0.0'] = ['count' => 3, 'first_at' => 100, 'last_at' => 100, 'locked_until' => $until];
        return $d;
    });
};
$fill([]);
$lockOldest(100000);
aegis_mfa_record_failure('10.9.9.9', 'root', 99999);
$fl = aegis_mfa_read_json(aegis_mfa_lockout_path())['failures'];
t('a locked address is not the one dropped', count($fl) === aegis_mfa_failures_max()
    && isset($fl['10.2.0.0'], $fl['10.9.9.9']) && !isset($fl['10.2.0.1']) && isset($fl['10.2.0.2']));
t('the address kept is still locked', aegis_mfa_is_locked('10.2.0.0', 99999));

$fill([]);
$lockOldest(50000);
aegis_mfa_record_failure('10.9.9.9', 'root', 99999);
$fl = aegis_mfa_read_json(aegis_mfa_lockout_path())['failures'];
t('a lock that ran out is dropped like any other entry', count($fl) === aegis_mfa_failures_max()
    && !isset($fl['10.2.0.0']) && isset($fl['10.2.0.1'], $fl['10.9.9.9']));

$fill(['locked_until' => 100000]);
aegis_mfa_record_failure('10.9.9.9', 'root', 99999);
$fl = aegis_mfa_read_json(aegis_mfa_lockout_path())['failures'];
t('with every entry locked the new address is still counted', count($fl) === aegis_mfa_failures_max()
    && ($fl['10.9.9.9']['count'] ?? 0) === 1 && !isset($fl['10.2.0.0']) && isset($fl['10.2.0.1']));

$acct = function () { return aegis_mfa_read_json(aegis_mfa_lockout_path())['accounts'] ?? null; };
$cfgKeep = (string)file_get_contents(AEGIS_MFA_FLASH_DIR . '/config.json');
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'lockout' => ['threshold' => 3, 'window_seconds' => 100, 'lock_seconds' => 60, 'account_threshold' => 6]]);
aegis_mfa_config(true);
@unlink(aegis_mfa_lockout_path());
$left = [];
foreach (['10.3.0.1', '10.3.0.2', '10.3.0.3'] as $i => $addr) {
    $left[] = aegis_mfa_record_failure($addr, 'root', 2000 + $i, true);
    $left[] = aegis_mfa_record_failure($addr, 'root', 2000 + $i, true);
}
t('account: attempts left follow the tighter limit', $left === [2, 1, 2, 1, 1, 0]);
t('account: no address is locked', !aegis_mfa_is_locked('10.3.0.1', 2003) && !aegis_mfa_is_locked('10.3.0.2', 2003)
    && !aegis_mfa_is_locked('10.3.0.3', 2003));
t('account: locked for any address', aegis_mfa_lock_remaining('10.3.0.9', 2003, 'root') === 59
    && aegis_mfa_lock_remaining('', 2003, 'root') === 59);
t('account: other accounts are not', aegis_mfa_lock_remaining('10.3.0.9', 2003, 'media') === 0
    && aegis_mfa_lock_remaining('10.3.0.9', 2003) === 0);
t('account: the lock ends on its own', aegis_mfa_lock_remaining('10.3.0.9', 2062, 'root') === 0);
aegis_mfa_record_failure('10.3.0.4', 'root', 2010, true);
t('account: a failure during the lock does not lift it', aegis_mfa_lock_remaining('', 2010, 'root') === 52);
t('account: counting starts again after the lock', aegis_mfa_record_failure('10.3.0.5', 'root', 2063, true) === 2
    && ($acct()['root'] ?? null) === ['count' => 1, 'first_at' => 2063]);

@unlink(aegis_mfa_lockout_path());
for ($i = 1; $i <= 8; $i++) aegis_mfa_record_failure("10.3.1.$i", 'root', 3000);
t('account: failures without a code are not counted', $acct() === null);

for ($i = 1; $i <= 5; $i++) aegis_mfa_record_failure("10.3.2.$i", 'root', 4000, true);
t('account: five of six, not locked', ($acct()['root']['count'] ?? 0) === 5 && aegis_mfa_lock_remaining('', 4001, 'root') === 0);
t('account: the count runs over the lock time', aegis_mfa_record_failure('10.3.2.6', 'root', 4061, true) === 2
    && ($acct()['root']['count'] ?? 0) === 1 && aegis_mfa_lock_remaining('', 4061, 'root') === 0);
for ($i = 1; $i <= 5; $i++) aegis_mfa_record_failure("10.3.3.$i", 'root', 4062, true);
t('account: six inside the lock time lock it', aegis_mfa_lock_remaining('', 4062, 'root') === 60);

aegis_mfa_record_failure('10.3.4.1', 'media', 4062, true);
aegis_mfa_record_failure('10.3.4.2', 'guest', 3000, true);
aegis_mfa_prune_lockouts(4100);
t('prune keeps a locked and a recent account, drops a stale one',
    array_keys($acct() ?? []) === ['root', 'media']);

t('unlock account: clears the lock', aegis_mfa_unlock_account('root') === true
    && aegis_mfa_lock_remaining('', 4063, 'root') === 0 && array_keys($acct() ?? []) === ['media']);
t('unlock account: nothing to clear', aegis_mfa_unlock_account('root') === false && aegis_mfa_unlock_account('') === false);

@unlink(aegis_mfa_lockout_path());
for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.3.5.1', 'root', 5000, true);
for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.3.5.2', 'root', 5000, true);
aegis_mfa_record_failure('10.3.5.3', 'media', 5000, true);
t('unlock address: account and address both locked before', aegis_mfa_is_locked('10.3.5.1', 5001)
    && aegis_mfa_lock_remaining('', 5001, 'root') === 59);
t('unlock address: lifts the account lock of that row', aegis_mfa_unlock_ip('10.3.5.1', 5001) === true
    && aegis_mfa_lock_remaining('10.3.5.1', 5001, 'root') === 0 && array_keys($acct() ?? []) === ['media']);
t('unlock address: the other address stays locked', aegis_mfa_is_locked('10.3.5.2', 5001));

foreach ([0, -1, 'x'] as $off) {
    aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
        ['enabled' => true, 'lockout' => ['threshold' => 3, 'window_seconds' => 100, 'lock_seconds' => 60, 'account_threshold' => $off]]);
    aegis_mfa_config(true);
    @unlink(aegis_mfa_lockout_path());
    $left = [];
    for ($i = 1; $i <= 30; $i++) $left[] = aegis_mfa_record_failure("10.3.6.$i", 'root', 6000, true);
    t('account: limit off with ' . json_encode($off), $acct() === null && array_unique($left) === [2]);
}
file_put_contents(AEGIS_MFA_FLASH_DIR . '/config.json', $cfgKeep);
t('account: default limit is 20', aegis_mfa_config(true)['lockout']['account_threshold'] === 20);

$NLOG  = $work . '/notify.log';
$nlog  = function () use ($NLOG) { return @file($NLOG, FILE_IGNORE_NEW_LINES) ?: []; };
$nsent = function () use ($nlog) { return array_chunk($nlog(), 8); };
t('notify: no script, nothing sent', aegis_mfa_notify_bin() === '' && aegis_mfa_notify('s', 't', 'normal') === false);
file_put_contents(AEGIS_MFA_NOTIFY_BIN, "#!/bin/sh\nprintf '%s\\n' \"\$@\" >> " . escapeshellarg($NLOG) . "\nexit \${AMFA_RC:-0}\n");
t('notify: a script that cannot run, nothing sent', aegis_mfa_notify_bin() === '' && aegis_mfa_notify('s', 't', 'normal') === false && $nlog() === []);
chmod(AEGIS_MFA_NOTIFY_BIN, 0755);
t('notify: script found', aegis_mfa_notify_bin() === AEGIS_MFA_NOTIFY_BIN);
$hostile = "it's \$(echo RAN) `echo RAN`; echo RAN";
t('notify: sent with the four fields as they are', aegis_mfa_notify($hostile, 'text "quoted" & more', 'warning') === true
    && $nlog() === ['-e', 'Aegis MFA', '-s', $hostile, '-d', 'text "quoted" & more', '-i', 'warning']);
putenv('AMFA_RC=3');
t('notify: a script that fails counts as not sent', aegis_mfa_notify('s', 't', 'normal') === false);
putenv('AMFA_RC');
@unlink($NLOG);

aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'lockout' => ['threshold' => 5, 'window_seconds' => 300, 'lock_seconds' => 900, 'account_threshold' => 20]]);
aegis_mfa_config(true);
@unlink(aegis_mfa_lockout_path());
aegis_mfa_record_failure('10.5.0.1', 'root', 7000, true);
aegis_mfa_record_failure('10.5.0.5', 'media', 7000, true);
t('lock notice: sent the first time', aegis_mfa_account_lock_alert('root') === true && count($nsent()) === 1);
$n = $nsent()[0] ?? [];
t('lock notice: names the account', ($n[3] ?? '') === 'Aegis MFA locked the sign-in codes for root' && ($n[7] ?? '') === 'alert');
t('lock notice: numbers from the settings',
    strpos($n[5] ?? '', '20 wrong codes in 15 minutes, counted across all addresses. ') === 0
    && strpos($n[5], 'refused for the next 15 minutes,') !== false && strpos($n[5], 'aegis-mfa unlock root ') !== false);
t('lock notice: once a day for the account', aegis_mfa_account_lock_alert('root') === false && count($nsent()) === 1);
t('lock notice: another account gets its own', aegis_mfa_account_lock_alert('media') === true && count($nsent()) === 2
    && $nsent()[1][3] === 'Aegis MFA locked the sign-in codes for media');
t('lock notice: failed codes today untouched', aegis_mfa_read_json(aegis_mfa_lockout_path())['day']['count'] === 2);
aegis_mfa_record_failure('10.5.0.6', 'root', 7000 + 86400, true);
t('lock notice: again on another day', aegis_mfa_account_lock_alert('root') === true && count($nsent()) === 3);
aegis_mfa_write_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    ['enabled' => true, 'lockout' => ['threshold' => 5, 'window_seconds' => 300, 'lock_seconds' => 45, 'account_threshold' => 7]]);
aegis_mfa_config(true);
@unlink(aegis_mfa_lockout_path());
t('lock notice: one minute reads as one minute', aegis_mfa_account_lock_alert('root') === true
    && strpos($nsent()[3][5], '7 wrong codes in 1 minute, counted across all addresses. ') === 0 && strpos($nsent()[3][5], 'the next 1 minute,') !== false);
chmod(AEGIS_MFA_NOTIFY_BIN, 0644);
t('lock notice: no script, no error', aegis_mfa_account_lock_alert('media') === false && count($nsent()) === 4);
chmod(AEGIS_MFA_NOTIFY_BIN, 0755);
t('lock notice: and the day was not used up', aegis_mfa_account_lock_alert('media') === true && count($nsent()) === 5);
foreach (['', 'root x', '<b>root</b>', '$(id)', str_repeat('a', 33)] as $junk) {
    t('lock notice: no notice for the name ' . json_encode($junk), aegis_mfa_account_lock_alert($junk) === false && count($nsent()) === 5);
}
t('lock notice: a refused name leaves no mark', array_keys(aegis_mfa_read_json(aegis_mfa_lockout_path())['day']['alerted']) === ['root', 'media']);
putenv('AMFA_RC=3');
aegis_mfa_record_failure('10.5.0.7', 'root', 7000 + 3 * 86400, true);
t('lock notice: a script that fails is reported as not sent', aegis_mfa_account_lock_alert('root') === false && count($nsent()) === 6);
putenv('AMFA_RC');
t('lock notice: and the next lock of that day sends it', aegis_mfa_account_lock_alert('root') === true && count($nsent()) === 7
    && aegis_mfa_account_lock_alert('root') === false && count($nsent()) === 7);
@unlink($NLOG);
@unlink(aegis_mfa_lockout_path());
file_put_contents(AEGIS_MFA_FLASH_DIR . '/config.json', $cfgKeep);
aegis_mfa_config(true);

@unlink(aegis_mfa_lockout_path());
@unlink(aegis_mfa_history_path());
for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.0.0.13', 'root', 9500);
t('unlock rejects junk', aegis_mfa_unlock_ip('not-an-ip') === false);
t('unlock rejects a path', aegis_mfa_unlock_ip('../../etc/passwd') === false);
t('unlock of an unknown address is harmless', aegis_mfa_unlock_ip('10.0.0.99', 9600) === true
    && count(aegis_mfa_lockout_history(9600)) === 1 && aegis_mfa_is_locked('10.0.0.13', 9600));
t('unlock succeeds', aegis_mfa_unlock_ip('10.0.0.13', 9600) === true);
t('unlock lifts the lock', !aegis_mfa_is_locked('10.0.0.13', 9600));
$row = aegis_mfa_lockout_history(9600)[0] ?? [];
t('unlock keeps the row', ($row['ip'] ?? '') === '10.0.0.13' && ($row['locked_at'] ?? 0) === 9500
    && ($row['count'] ?? 0) === 3);
t('unlocked row reads as expired', ($row['remaining'] ?? -1) === 0);
t('unlock leaves an expired row alone', aegis_mfa_unlock_ip('10.0.0.13', 9700) === true
    && aegis_mfa_history_ram()['10.0.0.13']['locked_until'] === 9600);

for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.0.0.14', 'root', 9700);
aegis_mfa_flush_lockout_history();
@unlink(aegis_mfa_lockout_path());
$live = array_column(aegis_mfa_lockout_history(9800), 'remaining', 'ip');
t('a restart ends the lock, and the flash row says so', ($live['10.0.0.14'] ?? -1) === 0 && !aegis_mfa_is_locked('10.0.0.14', 9800));
t('unlock works on a flash-only row', aegis_mfa_unlock_ip('10.0.0.14', 9800) === true);
$live = array_column(aegis_mfa_lockout_history(9800), 'remaining', 'ip');
t('flash-only row kept, expired', ($live['10.0.0.14'] ?? -1) === 0 && count($live) === 2);
t('unlock reaches the flash with the next flush', aegis_mfa_flush_lockout_history() === true
    && aegis_mfa_history_disk()['10.0.0.14']['locked_until'] === 9800);
@unlink(aegis_mfa_lockout_path());
@unlink(aegis_mfa_history_path());

$row = function (int $at) { return ['count' => 3, 'locked_at' => $at, 'locked_until' => $at + 900, 'username' => 'root']; };
aegis_mfa_write_json(aegis_mfa_history_path(), ['version' => 1, 'entries' =>
    ['10.7.0.1' => $row(9100), '10.7.0.2' => $row(9200), '10.7.0.3' => $row(100)]]);
for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.7.0.2', 'root', 9300);
$live = array_column(aegis_mfa_lockout_history(9400), 'remaining', 'ip');
t('history: only a lock that holds now has time left', $live === ['10.7.0.2' => 800, '10.7.0.1' => 0, '10.7.0.3' => 0]);
t('history: as many as the Locked IPs count', count(array_filter($live)) === 1);
t('clear counts the rows of the flash drive', aegis_mfa_clear_lockout_history(9400) === 2
    && array_column(aegis_mfa_lockout_history(9400), 'ip') === ['10.7.0.2'] && array_keys(aegis_mfa_history_disk()) === ['10.7.0.2']);
t('clear with nothing but a live lock', aegis_mfa_clear_lockout_history(9400) === 0 && count(aegis_mfa_lockout_history(9400)) === 1);
aegis_mfa_flush_lockout_history();
t('clear counts an address once when both copies hold it', isset(aegis_mfa_history_ram()['10.7.0.2'], aegis_mfa_history_disk()['10.7.0.2'])
    && aegis_mfa_clear_lockout_history(20000) === 1 && aegis_mfa_lockout_history(20000) === []);
@unlink(aegis_mfa_history_path());
t('clear on an empty history writes no file', aegis_mfa_clear_lockout_history(20000) === 0 && !is_file(aegis_mfa_history_path()));
t('delete without a history file writes none', aegis_mfa_forget_lockout('10.7.0.2') === true && !is_file(aegis_mfa_history_path()));

for ($i = 0; $i < 3; $i++) aegis_mfa_record_failure('10.7.0.9', 'root', 9500);
$hold = fopen(AEGIS_MFA_STATE_DIR . '/lockouts.json.lock', 'c');
flock($hold, LOCK_EX);
$late = proc_open([PHP_BINARY, __FILE__, 'flush', $work], [1 => ['pipe', 'w']], $pipes);
fgets($pipes[1]);
usleep(300000);
aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) { unset($d['history']['10.7.0.9']); return $d; });
flock($hold, LOCK_UN);
fclose($hold);
$out = stream_get_contents($pipes[1]);
proc_close($late);
t('a row deleted while the ten-minute save waits does not come back', trim($out) === 'done' && aegis_mfa_history_disk() === []);
@unlink(aegis_mfa_lockout_path());
@unlink(aegis_mfa_history_path());

foreach ([
    ['https://Tower.Example.COM',     'https://tower.example.com'],
    ['https://tower.example.com/',    'https://tower.example.com'],
    ['  https://TOWER.example.com// ', 'https://tower.example.com'],
    ['https://tower.example.com:8443', 'https://tower.example.com:8443'],
    ['https://tower.example.com:443', 'https://tower.example.com'],
    ['https://TOWER.example.com:443/', 'https://tower.example.com'],
    ['https://tower.example.com:4430', 'https://tower.example.com:4430'],
    ['https://[fd00::443]', 'https://[fd00::443]'],
    ['https://[fd00::1]:443', 'https://[fd00::1]'],
    ['', ''],
] as [$in, $want]) {
    t("origin normalised: '$in'", aegis_mfa_webauthn_normalize_origin($in) === $want);
}
foreach ([
    'https://tower.example.com'         => true,
    'https://tower.example.com:8443'    => true,
    'HTTPS://Tower.Example.COM'         => true,
    ' https://tower.example.com '       => true,
    'https://tower'                     => true,
    'https://my_tower.lan'              => true,
    'https://192.168.1.10'              => true,
    'https://[fd00::1]:8443'            => true,
    'https://xn--mnchen-3ya.example'    => true,
    'https://user:pw@tower.example.com' => false,
    'https://user@tower.example.com'    => false,
    'https://tower.example.com?x=1'     => false,
    'https://tower.example.com#top'     => false,
    'https://tower.example.com/'        => false,
    'https://tower.example.com/path'    => false,
    'https://tower.example.com\\x'      => false,
    'https://tower.example.com:443'     => true,
    'https://tower.example.com:1'       => true,
    'https://tower.example.com:65535'   => true,
    'https://tower.example.com:65536'   => false,
    'https://tower.example.com:99999'   => false,
    'https://tower.example.com:0'       => false,
    'https://tower.example.com:0443'    => false,
    'https://tower.example.com:'        => false,
    'https://tower.example.com:123456'  => false,
    'https://tower example.com'         => false,
    "https://tower.example.com\nx"      => false,
    'https://münchen.example'           => false,
    'https://.example.com'              => false,
    'https://[fd00::1'                  => false,
    'https://'                          => false,
    'http://tower.example.com'          => false,
    'tower.example.com'                 => false,
    ''                                  => false,
] as $in => $want) {
    t('passkey address ' . ($want ? 'accepted' : 'refused') . ': ' . json_encode($in), aegis_mfa_webauthn_valid_origin($in) === $want);
}
aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    function ($c) { $c['webauthn_rp_origin'] = 'https://Tower.Example.COM/'; return $c; });
aegis_mfa_config(true);
t('saved mixed-case origin reads lowercase', aegis_mfa_webauthn_rp_origin() === 'https://tower.example.com');
t('rp id from a mixed-case origin is lowercase', aegis_mfa_webauthn_rp_id() === 'tower.example.com');
$keepServer = $_SERVER;
$_SERVER['HTTPS'] = 'on';
$_SERVER['HTTP_HOST'] = 'Tower.Example.com';
t('mixed-case origin still matches the request', aegis_mfa_webauthn_available() === true);
$_SERVER = $keepServer;
aegis_mfa_update_json(AEGIS_MFA_FLASH_DIR . '/config.json',
    function ($c) { unset($c['webauthn_rp_origin']); return $c; });
aegis_mfa_config(true);

t('server name never empty', aegis_mfa_server_name() !== '');

$keep = $_SERVER;
foreach ([
    ['document', null, 'GET',  true,  'navigation'],
    ['document', null, 'POST', true,  'form post'],
    ['empty',    null, 'GET',  false, 'xhr'],
    ['script',   null, 'GET',  false, 'script tag'],
    ['image',    null, 'GET',  false, 'image'],
    [null, 'text/html,application/xhtml+xml', 'GET', true,  'old browser, html accept'],
    [null, 'application/json',                'GET', false, 'old client, json accept'],
    [null, '',                                'GET', true,  'no headers at all'],
] as [$dest, $accept, $method, $want, $label]) {
    $_SERVER = ['REQUEST_METHOD' => $method];
    if ($dest !== null)   $_SERVER['HTTP_SEC_FETCH_DEST'] = $dest;
    if ($accept !== null) $_SERVER['HTTP_ACCEPT'] = $accept;
    t("wants page: $label", aegis_mfa_request_wants_page() === $want);
}
$_SERVER = $keep;

foreach ([
    'scalar rows'   => ['version' => 1, 'entries' => ['1.1.1.1' => 'x', '2.2.2.2' => 'y']],
    'entries scalar'=> ['version' => 1, 'entries' => 'nonsense'],
    'no entries'    => ['version' => 1],
    'null row'      => ['version' => 1, 'entries' => ['1.1.1.1' => null]],
] as $name => $bad) {
    aegis_mfa_write_json(aegis_mfa_history_path(), $bad);
    $threw = false;
    try {
        aegis_mfa_lockout_history(1000);
        aegis_mfa_flush_lockout_history();
        aegis_mfa_clear_lockout_history(2000);
    } catch (\Throwable $e) { $threw = true; }
    t("corrupt history survives: $name", $threw === false);
}
file_put_contents(aegis_mfa_history_path(), '{"entries":{"1.1.1.1":');
t('truncated history reads empty', aegis_mfa_history_disk() === []);
aegis_mfa_save_failed('');
aegis_mfa_clear_lockout_history(2000);
t('clear replaces a truncated history file', aegis_mfa_stored_json(aegis_mfa_history_path()) === []
    && aegis_mfa_save_failed() === '');
file_put_contents(aegis_mfa_history_path(), '{"entries":{"1.1.1.1":');
t('delete replaces a truncated history file', aegis_mfa_forget_lockout('1.1.1.1') === true
    && aegis_mfa_stored_json(aegis_mfa_history_path()) === [] && aegis_mfa_save_failed() === '');
@unlink(aegis_mfa_history_path());

file_put_contents($cdir . '/dynamix.cfg', "[display]\ntheme=\"azure\"\n");
file_put_contents($cdir . '/default.cfg', "[display]\ntheme=\"white\"\n");
define('AEGIS_MFA_DYNAMIX_CFG', $cdir . '/dynamix.cfg');
define('AEGIS_MFA_DYNAMIX_DEFAULT', $cdir . '/default.cfg');

t('theme from user file', aegis_mfa_theme() === 'azure');
$GLOBALS['display'] = ['theme' => 'black'];
t('emhttp global wins',  aegis_mfa_theme() === 'black');
$GLOBALS['display'] = ['theme' => 'nonsense'];
t('junk global ignored', aegis_mfa_theme() === 'azure');
unset($GLOBALS['display']);

file_put_contents($cdir . '/dynamix.cfg', "[display]\nsomething=\"else\"\n");
t('falls back to defaults', aegis_mfa_theme() === 'white');
@unlink($cdir . '/dynamix.cfg');
t('missing user file ok',   aegis_mfa_theme() === 'white');
@unlink($cdir . '/default.cfg');
t('no file falls back light', aegis_mfa_theme() === 'white');

t('white is light', aegis_mfa_theme_is_light('white') === true);
t('azure is light', aegis_mfa_theme_is_light('azure') === true);
t('black is dark',  aegis_mfa_theme_is_light('black') === false);
t('gray is dark',   aegis_mfa_theme_is_light('gray') === false);

$cfgP = AEGIS_MFA_FLASH_DIR . '/config.json';
$secP = AEGIS_MFA_FLASH_DIR . '/secrets.json';
file_put_contents($cfgP, '{}');
@unlink($secP);
t('a readable file and a missing one are not listed', aegis_mfa_unreadable() === []);
file_put_contents($secP, '');
t('an empty file is not listed', aegis_mfa_unreadable() === []);
file_put_contents($secP, '{"users":');
t('a cut-off enrolment file is listed', aegis_mfa_unreadable() === ['secrets.json']);
file_put_contents($cfgP, "\xEF\xBB\xBF{}");
t('a settings file saved with a byte order mark is listed too', aegis_mfa_unreadable() === ['config.json', 'secrets.json']);
file_put_contents($cfgP, '{"enabled": true,}');
file_put_contents($secP, '{}');
t('a trailing comma makes the settings file unreadable', aegis_mfa_unreadable() === ['config.json']);

echo "\nhelpers.test.php: {$pass} passed, {$fail} failed\n";
exit($fail === 0 ? 0 : 1);
