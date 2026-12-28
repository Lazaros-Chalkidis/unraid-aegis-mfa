<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

function aegis_mfa_flash(): string {
    return defined('AEGIS_MFA_FLASH_DIR') ? AEGIS_MFA_FLASH_DIR : '/boot/config/plugins/aegis.mfa';
}

function aegis_mfa_state(): string {
    return defined('AEGIS_MFA_STATE_DIR') ? AEGIS_MFA_STATE_DIR : '/var/local/aegis.mfa';
}

function aegis_mfa_var_ini(): array {
    static $v = null;
    if ($v === null) {
        $path = defined('AEGIS_MFA_VAR_INI') ? AEGIS_MFA_VAR_INI : '/usr/local/emhttp/state/var.ini';
        $v = @parse_ini_file($path) ?: [];
    }
    return $v;
}

function aegis_mfa_server_name(): string {
    $name = trim((string)(aegis_mfa_var_ini()['NAME'] ?? ''));
    return $name !== '' ? $name : (gethostname() ?: 'Unraid');
}

function aegis_mfa_seen_webgui(string $user): bool {
    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    $u = $sec['users'][$user] ?? null;
    if (!is_array($u)) return false;

    return (int)($u['seen_at'] ?? 0) > 0 || ($u['status'] ?? '') === 'enrolled';
}

function aegis_mfa_valid_user(string $user): bool {
    return (bool)preg_match('/^[a-z_][a-z0-9._-]{0,31}$/i', $user);
}

function aegis_mfa_mark_seen(string $user, ?int $now = null): bool {
    if (!aegis_mfa_valid_user($user)) return false;
    if (aegis_mfa_seen_webgui($user)) return false;
    $now = $now ?? time();
    $wrote = false;
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($sec) use ($user, $now, &$wrote) {
            if (!isset($sec['users']) || !is_array($sec['users'])) $sec['users'] = [];

            if (!isset($sec['users'][$user]) || !is_array($sec['users'][$user])) {
                $sec['users'][$user] = [];
            }
            if ((int)($sec['users'][$user]['seen_at'] ?? 0) > 0) return $sec;
            $sec['users'][$user]['seen_at'] = $now;
            $wrote = true;
            return $sec;
        });
    return $wrote;
}

function aegis_mfa_display(string $key, callable $ok): string {
    $v = $GLOBALS['display'][$key] ?? null;
    if (is_string($v) && $ok($v)) return $v;

    $files = [
        defined('AEGIS_MFA_DYNAMIX_CFG') ? AEGIS_MFA_DYNAMIX_CFG
            : '/boot/config/plugins/dynamix/dynamix.cfg',
        defined('AEGIS_MFA_DYNAMIX_DEFAULT') ? AEGIS_MFA_DYNAMIX_DEFAULT
            : '/usr/local/emhttp/plugins/dynamix/default.cfg',
    ];
    foreach ($files as $f) {
        $cfg = @parse_ini_file($f, true);
        $v   = is_array($cfg) ? ($cfg['display'][$key] ?? null) : null;
        if (is_string($v) && $ok($v)) return $v;
    }
    return '';
}

function aegis_mfa_theme(): string {
    return aegis_mfa_display('theme', function ($t) {
        return in_array($t, ['black', 'white', 'azure', 'gray'], true);
    }) ?: 'white';
}

function aegis_mfa_theme_is_light(string $theme): bool {
    return in_array($theme, ['white', 'azure'], true);
}

function aegis_mfa_locale(): string {
    return aegis_mfa_display('locale', function ($l) {
        return $l === '' || preg_match('/^[a-z]{2,3}_[A-Z]{2}$/D', $l) === 1;
    });
}

function aegis_mfa_messages(bool $reload = false): array {
    static $cache = null;
    if ($cache !== null && !$reload) return $cache;
    $dir  = defined('AEGIS_MFA_LANGUAGES') ? AEGIS_MFA_LANGUAGES : dirname(__DIR__) . '/languages';
    $file = $dir . '/' . aegis_mfa_locale() . '.js';
    $raw  = is_readable($file) ? (string)@file_get_contents($file) : '';
    $dec  = preg_match('/\{.*\}/s', $raw, $m) ? json_decode($m[0], true) : null;
    return $cache = array_filter(is_array($dec) ? $dec : [], function ($v) {
        return is_string($v) && $v !== '';
    });
}

function aegis_mfa_lang(): string {
    return aegis_mfa_messages() ? str_replace('_', '-', aegis_mfa_locale()) : 'en';
}

function aegis_mfa_fill(string $text, array $params): string {
    $map = [];
    foreach ($params as $k => $v) $map['{' . $k . '}'] = (string)$v;
    return strtr($text, $map);
}

function aegis_mfa_t(string $message, array $params = []): string {
    return aegis_mfa_fill(aegis_mfa_messages()[$message] ?? $message, $params);
}

function aegis_mfa_e(string $message, array $params = []): string {
    return htmlspecialchars(aegis_mfa_t($message, $params), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function aegis_mfa_h(string $message, array $markup): string {
    return aegis_mfa_fill(aegis_mfa_e($message), $markup);
}

function aegis_mfa_read_json(string $path): ?array {
    $raw = is_file($path) ? @file_get_contents($path) : false;
    $dec = is_string($raw) ? json_decode($raw, true) : null;
    return is_array($dec) ? $dec : null;
}

function aegis_mfa_stored_json(string $path): ?array {
    $raw = is_file($path) ? @file_get_contents($path) : '';
    if ($raw === false) return null;
    if (trim($raw) === '') return [];
    $dec = json_decode($raw, true);
    return is_array($dec) ? $dec : null;
}

function aegis_mfa_unreadable(): array {
    $bad = [];
    foreach (['config.json', 'secrets.json'] as $f) {
        if (aegis_mfa_stored_json(aegis_mfa_flash() . '/' . $f) === null) $bad[] = $f;
    }
    return $bad;
}

function aegis_mfa_save_failed(?string $path = null): string {
    static $last = '';
    if ($path !== null) $last = basename($path);
    return $last;
}

function aegis_mfa_replace_json(string $path, array $data, int $mode): bool {
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    $tmp  = $path . '.tmp';
    $fp   = $json === false ? false : @fopen($tmp, 'w');
    if ($fp === false) return false;
    @chmod($tmp, $mode);
    $ok = fwrite($fp, $json) === strlen($json) && fflush($fp) && fsync($fp);
    fclose($fp);
    $ok = $ok && @rename($tmp, $path);
    if (!$ok) @unlink($tmp);
    return $ok;
}

function aegis_mfa_update_json(string $path, callable $fn, int $mode = 0600, bool $heal = false): bool {
    $dir   = dirname($path);
    $state = aegis_mfa_state();
    $guard = $state . '/' . basename($path) . '.lock';
    $ok    = false;
    $skip  = false;
    $lock  = (is_dir($dir) || @mkdir($dir, 0700, true)) && (is_dir($state) || @mkdir($state, 0700, true))
        ? @fopen($guard, 'c') : false;
    if ($lock !== false) {
        @chmod($guard, 0600);
        if (flock($lock, LOCK_EX)) {
            $old  = aegis_mfa_stored_json($path);
            $read = $old !== null;
            if ($read || $heal || strpos($path, $state . '/') === 0) {
                $new  = $fn($read ? $old : []);
                $skip = !is_array($new);
                if (!$skip) $ok = ($read && $new === $old) || aegis_mfa_replace_json($path, $new, $mode);
            }
            flock($lock, LOCK_UN);
        }
        fclose($lock);
    }
    if (!$ok && !$skip) aegis_mfa_save_failed($path);
    return $ok;
}

function aegis_mfa_write_json(string $path, array $data, int $mode = 0600): bool {
    return aegis_mfa_update_json($path, function ($old) use ($data) { return $data; }, $mode, true);
}

function aegis_mfa_config(bool $reload = false): array {
    static $cache = null;
    if ($cache !== null && !$reload) return $cache;
    $defaults = [
        'version'           => 1,
        'enabled'           => false,
        'enforce_after'     => 0,
        'trust_lan'         => [],
        'trusted_proxies'   => [],
        'lockout'           => ['threshold' => 5, 'window_seconds' => 300, 'lock_seconds' => 900, 'account_threshold' => 20],
        'lockout_history'   => true,
        'grace_period_days' => 2,
        'webauthn_rp_origin'=> '',
        'webauthn_assume_https' => false,
    ];
    $file = aegis_mfa_read_json(aegis_mfa_flash() . '/config.json');
    if (!is_array($file)) $file = [];
    $cfg = array_replace($defaults, $file);
    $cfg['lockout'] = array_replace($defaults['lockout'],
        is_array($file['lockout'] ?? null) ? $file['lockout'] : []);
    foreach (['trust_lan', 'trusted_proxies'] as $k) {
        if (!is_array($cfg[$k])) $cfg[$k] = [];
    }
    return $cache = $cfg;
}

function aegis_mfa_disabled_by_flag(): bool {
    return is_file(aegis_mfa_flash() . '/DISABLE.flag');
}

function aegis_mfa_enabled(): bool {
    if (aegis_mfa_disabled_by_flag()) return false;
    return !empty(aegis_mfa_config()['enabled']);
}

function aegis_mfa_enforcing(?int $now = null): bool {
    return ($now ?? time()) >= (int)(aegis_mfa_config()['enforce_after'] ?? 0);
}

function aegis_mfa_webauthn_normalize_origin(string $origin): string {
    return preg_replace('/:443$/', '', strtolower(rtrim(trim($origin), '/')));
}

function aegis_mfa_webauthn_rp_origin(): string {
    return aegis_mfa_webauthn_normalize_origin((string)(aegis_mfa_config()['webauthn_rp_origin'] ?? ''));
}

function aegis_mfa_webauthn_configured(): bool {
    return aegis_mfa_webauthn_rp_origin() !== '';
}

function aegis_mfa_webauthn_rp_id(): string {
    $host = parse_url(aegis_mfa_webauthn_rp_origin(), PHP_URL_HOST);
    return is_string($host) ? $host : '';
}

function aegis_mfa_webauthn_current_origin(): string {
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || !empty(aegis_mfa_config()['webauthn_assume_https']);
    $host = (string)($_SERVER['HTTP_HOST'] ?? '');
    if ($host === '') return '';
    return aegis_mfa_webauthn_normalize_origin(($https ? 'https://' : 'http://') . $host);
}

function aegis_mfa_webauthn_available(): bool {
    if (!aegis_mfa_webauthn_configured()) return false;
    $cur = aegis_mfa_webauthn_current_origin();
    return $cur !== '' && $cur === aegis_mfa_webauthn_rp_origin();
}

function aegis_mfa_webauthn_valid_origin(string $origin): bool {
    return preg_match('#^https://([a-z0-9][a-z0-9._-]*|\[[0-9a-f:.]+\])(?::([1-9][0-9]{0,4}))?$#i', trim($origin), $m)
        && (int)($m[2] ?? 0) <= 65535;
}

function aegis_mfa_cidr_match(string $ip, string $cidr): bool {
    $ip_bin = @inet_pton($ip);
    if ($ip_bin === false) return false;
    if (strpos($cidr, '/') === false) {
        $sub_bin = @inet_pton($cidr);
        return $sub_bin !== false && $ip_bin === $sub_bin;
    }
    list($subnet, $bits) = explode('/', $cidr, 2);
    $sub_bin = @inet_pton($subnet);
    if ($sub_bin === false || !ctype_digit($bits)) return false;
    if (strlen($ip_bin) !== strlen($sub_bin)) return false;
    $bits = (int)$bits;
    if ($bits < 0 || $bits > strlen($ip_bin) * 8) return false;
    $bytes = intdiv($bits, 8);
    $rem   = $bits % 8;
    if ($bytes > 0 && substr($ip_bin, 0, $bytes) !== substr($sub_bin, 0, $bytes)) return false;
    if ($rem > 0) {
        $mask = 0xff << (8 - $rem) & 0xff;
        if ((ord($ip_bin[$bytes]) & $mask) !== (ord($sub_bin[$bytes]) & $mask)) return false;
    }
    return true;
}

function aegis_mfa_ip_trusted(string $ip, ?array $cidrs = null): bool {
    $cfg = aegis_mfa_config();
    if (in_array($ip, $cfg['trusted_proxies'], true)) return false;
    foreach ($cidrs ?? $cfg['trust_lan'] as $cidr) {
        if (is_string($cidr) && aegis_mfa_cidr_match($ip, $cidr)) return true;
    }
    return false;
}

function aegis_mfa_client_ip(): string {
    $remote  = $_SERVER['REMOTE_ADDR'] ?? '';
    $proxies = aegis_mfa_config()['trusted_proxies'];
    if ($remote === '' || !in_array($remote, $proxies, true)) return $remote;
    $hops = array_map('trim', explode(',', (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '')));
    for ($i = count($hops) - 1; $i >= 0; $i--) {
        if (filter_var($hops[$i], FILTER_VALIDATE_IP) === false) break;
        if (!in_array($hops[$i], $proxies, true)) return $hops[$i];
    }
    return $remote;
}

function aegis_mfa_session_name(): string {
    return ini_get('session.name') ?: 'PHPSESSID';
}

function aegis_mfa_session_ensure(): bool {
    static $sealed = false;
    if (!$sealed) {
        $sealed = true;
        register_shutdown_function('aegis_mfa_hold_seal');
    }
    if (session_status() === PHP_SESSION_ACTIVE) return true;
    if (session_status() === PHP_SESSION_DISABLED) return false;
    return @session_start();
}

function aegis_mfa_hold_key(): string {
    return 'amfa_onhold';
}

function aegis_mfa_trust_key(): string {
    return 'amfa_trusted';
}

function aegis_mfa_hold_ready(): bool {
    return is_file(aegis_mfa_state() . '/hold.ready');
}

function aegis_mfa_held_user(): string {
    $u = $_SESSION[aegis_mfa_hold_key()] ?? null;
    return is_string($u) && $u !== '' && !empty($_SESSION['unraid_login']) ? $u : '';
}

function aegis_mfa_has_unraid_session(): bool {
    return !empty($_SESSION['unraid_login']) && aegis_mfa_current_user() !== '';
}

function aegis_mfa_current_user(): string {
    $u = $_SESSION['unraid_user'] ?? null;
    if (is_string($u) && $u !== '') return $u;
    return aegis_mfa_held_user();
}

function aegis_mfa_hold_apply(string $user): void {
    if ($user === '' || strpos($user, 'unraid_user') !== false || empty($_SESSION['unraid_login'])) return;
    $_SESSION[aegis_mfa_hold_key()] = $user;
    aegis_mfa_hold_seal();
}

function aegis_mfa_hold_release(): void {
    $user = aegis_mfa_held_user();
    unset($_SESSION[aegis_mfa_hold_key()]);
    if ($user !== '' && !isset($_SESSION['unraid_user'])) $_SESSION['unraid_user'] = $user;
}

function aegis_mfa_hold_seal(): void {
    if (!isset($_SESSION) || !is_array($_SESSION) || !isset($_SESSION[aegis_mfa_hold_key()])) return;
    foreach ($_SESSION as $k => $v) {
        if (strpos((string)$k, 'unraid_user') !== false || strpos(serialize($v), 'unraid_user') !== false) {
            unset($_SESSION[$k]);
        }
    }
}

function aegis_mfa_session_dir(): string {
    return defined('AEGIS_MFA_SESSION_DIR') ? AEGIS_MFA_SESSION_DIR : '/var/lib/php';
}

function aegis_mfa_session_files(): array {
    $dir = aegis_mfa_session_dir();
    $out = [];
    foreach (@scandir($dir) ?: [] as $f) {
        if (strncmp($f, 'sess_', 5) !== 0) continue;
        $p = $dir . '/' . $f;
        if (is_file($p) && !is_link($p)) $out[] = $p;
    }
    return $out;
}

function aegis_mfa_serial_end(string $s, int $p): ?int {
    $t = $s[$p] ?? '';
    if ($t === 'N') return ($s[$p + 1] ?? '') === ';' ? $p + 2 : null;
    if ($t === 'b' || $t === 'i' || $t === 'd') {
        $e = strpos($s, ';', $p);
        return $e === false ? null : $e + 1;
    }
    if ($t === 's') {
        if (!preg_match('/\Gs:(\d{1,9}):"/', $s, $m, 0, $p)) return null;
        $e = $p + strlen($m[0]) + (int)$m[1];
        return substr($s, $e, 2) === '";' ? $e + 2 : null;
    }
    if ($t === 'a') {
        if (!preg_match('/\Ga:(\d{1,9}):\{/', $s, $m, 0, $p)) return null;
        $q = $p + strlen($m[0]);
        for ($i = 2 * (int)$m[1]; $i > 0 && $q !== null; $i--) $q = aegis_mfa_serial_end($s, $q);
        return $q !== null && ($s[$q] ?? '') === '}' ? $q + 1 : null;
    }
    return null;
}

function aegis_mfa_session_decode(string $raw): ?array {
    $out = [];
    for ($p = 0, $n = strlen($raw); $p < $n; $p = $end) {
        $bar = strpos($raw, '|', $p);
        if ($bar === false) return null;
        $end = aegis_mfa_serial_end($raw, $bar + 1);
        if ($end === null) return null;
        $out[substr($raw, $p, $bar - $p)] = @unserialize(substr($raw, $bar + 1, $end - $bar - 1), ['allowed_classes' => false]);
    }
    return $out;
}

function aegis_mfa_sessions_end(string $user): int {
    if ($user === '') return 0;
    $own = session_id();
    $n = 0;
    foreach (aegis_mfa_session_files() as $p) {
        if ($own !== '' && basename($p) === 'sess_' . $own) continue;
        $s = aegis_mfa_session_decode((string)@file_get_contents($p));
        $who = $s['unraid_user'] ?? ($s[aegis_mfa_hold_key()] ?? null);
        if ($who === $user && @unlink($p)) $n++;
    }
    if ($n > 0) @syslog(LOG_NOTICE, "aegis-mfa: 2FA changed for $user, signed out $n other " . ($n === 1 ? 'session' : 'sessions'));
    return $n;
}

function aegis_mfa_mark_verified(?string $user = null): bool {
    if (!aegis_mfa_session_ensure()) return false;
    $user = $user ?? aegis_mfa_current_user();
    if ($user === '') return false;

    aegis_mfa_mark_seen($user);

    $_SESSION['aegis_mfa'] = ['verified' => true, 'user' => $user, 'at' => time()];
    if (aegis_mfa_held_user() === $user) aegis_mfa_hold_release();
    return true;
}

function aegis_mfa_session_verified(): bool {
    $m = $_SESSION['aegis_mfa'] ?? null;
    if (!is_array($m) || empty($m['verified'])) return false;
    $user = aegis_mfa_current_user();
    return $user !== '' && ($m['user'] ?? '') === $user;
}

function aegis_mfa_mark_nudged(?string $user = null): bool {
    if (!aegis_mfa_session_ensure()) return false;
    $user = $user ?? aegis_mfa_current_user();
    if ($user === '') return false;
    $m = $_SESSION['aegis_mfa'] ?? [];
    if (!is_array($m) || ($m['user'] ?? '') !== $user) $m = ['user' => $user];
    $m['nudged'] = time();
    $_SESSION['aegis_mfa'] = $m;
    aegis_mfa_mark_seen($user);
    return true;
}

function aegis_mfa_session_nudged(): bool {
    $m = $_SESSION['aegis_mfa'] ?? null;
    if (!is_array($m) || empty($m['nudged'])) return false;
    $user = aegis_mfa_current_user();
    return $user !== '' && ($m['user'] ?? '') === $user;
}

function aegis_mfa_request_is_navigation(): bool {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') return false;
    $dest = $_SERVER['HTTP_SEC_FETCH_DEST'] ?? null;
    if ($dest !== null) return $dest === 'document';
    return strpos((string)($_SERVER['HTTP_ACCEPT'] ?? ''), 'text/html') !== false;
}

function aegis_mfa_request_wants_page(): bool {
    $dest = $_SERVER['HTTP_SEC_FETCH_DEST'] ?? null;
    if ($dest !== null) return $dest === 'document';
    $accept = (string)($_SERVER['HTTP_ACCEPT'] ?? '');
    return $accept === '' || stripos($accept, 'text/html') !== false;
}

function aegis_mfa_unraid_users(?callable $getent = null): array {
    $getent = $getent ?? function (string $db): array {
        $out = [];
        @exec('/usr/bin/getent ' . escapeshellarg($db) . ' 2>/dev/null', $out);
        return $out;
    };

    $hashes = [];
    foreach ($getent('shadow') as $line) {
        $f = explode(':', $line);
        if (count($f) < 2) continue;
        $hashes[$f[0]] = $f[1];
    }
    $users = [];
    foreach ($getent('passwd') as $line) {
        $f = explode(':', $line);
        if (count($f) < 3) continue;
        $name = $f[0];
        $uid  = (int)$f[2];

        if ($name !== 'root' && $uid < 1000) continue;
        $h = $hashes[$name] ?? '';
        if ($h === '' || $h[0] === '*' || $h[0] === '!') continue;
        $users[] = $name;
    }
    return $users;
}

function aegis_mfa_grace_until(int $now): int {
    return aegis_mfa_enabled() ? $now + (int)aegis_mfa_config()['grace_period_days'] * 86400 : 0;
}

function aegis_mfa_sync_users(?callable $getent = null, ?int $now = null, bool $restart = false): array {
    $now   = $now ?? time();
    $live  = aegis_mfa_unraid_users($getent);

    if (!$live) return ['added' => [], 'removed' => [], 'skipped' => 'no_live_users'];

    $trustRemovals = in_array('root', $live, true);
    $until = aegis_mfa_grace_until($now);
    $added = []; $removed = []; $kept = [];
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($sec) use ($live, $until, $restart, $trustRemovals, &$added, &$removed, &$kept) {
            if (!isset($sec['users']) || !is_array($sec['users'])) $sec['users'] = [];
            $liveSet = array_flip($live);
            foreach ($live as $u) {
                if (!is_array($sec['users'][$u] ?? null)) $sec['users'][$u] = [];
                $status = $sec['users'][$u]['status'] ?? '';
                if ($status === '') {
                    $sec['users'][$u]['status'] = 'pending';
                    $added[] = $u;
                } elseif ($status !== 'pending' || (!$restart && (int)($sec['users'][$u]['grace_until'] ?? 0) > 0)) {
                    continue;
                }
                $sec['users'][$u]['grace_until'] = $until;
            }
            foreach (array_keys($sec['users']) as $u) {
                if (isset($liveSet[$u])) continue;

                $status = $sec['users'][$u]['status'] ?? '';
                if ($status === 'enrolled' || !$trustRemovals) { $kept[] = $u; continue; }
                unset($sec['users'][$u]);
                $removed[] = $u;
            }
            if (!isset($sec['version'])) $sec['version'] = 1;
            return $sec;
        });
    $res = ['added' => $added, 'removed' => $removed, 'live' => count($live)];
    if (!$trustRemovals) $res['skipped'] = 'no_root_in_list';
    if ($kept)           $res['kept']    = $kept;
    return $res;
}

function aegis_mfa_user_status(string $user, ?int $now = null): string {
    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    $u = $sec['users'][$user] ?? null;
    if (!is_array($u)) return 'none';
    $status = $u['status'] ?? '';
    if ($status === 'enrolled') return 'enrolled';
    if ($status === 'pending') {
        $grace = (int)($u['grace_until'] ?? 0);
        if ($grace > 0 && ($now ?? time()) > $grace && aegis_mfa_enabled()) return 'locked';
        return 'pending';
    }
    return 'none';
}

function aegis_mfa_get_secret(string $user): ?string {
    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    $s = $sec['users'][$user]['secret'] ?? null;
    return is_string($s) && $s !== '' ? $s : null;
}

function aegis_mfa_get_last_step(string $user): int {
    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    return (int)($sec['users'][$user]['last_step'] ?? 0);
}

function aegis_mfa_set_last_step(string $user, int $step): bool {
    $advanced = false;
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($sec) use ($user, $step, &$advanced) {
            if (!isset($sec['users'][$user]) || !is_array($sec['users'][$user])) return $sec;
            $cur = (int)($sec['users'][$user]['last_step'] ?? 0);
            if ($step > $cur) {
                $sec['users'][$user]['last_step'] = $step;
                $advanced = true;
            }
            return $sec;
        });
    return $advanced;
}

function aegis_mfa_lockout_path(): string {
    return aegis_mfa_state() . '/lockout.json';
}

function aegis_mfa_is_locked(string $ip, ?int $now = null): bool {
    return aegis_mfa_lock_remaining($ip, $now) > 0;
}

function aegis_mfa_lock_remaining(string $ip, ?int $now = null, string $user = ''): int {
    $d = aegis_mfa_read_json(aegis_mfa_lockout_path());
    $until = max((int)($d['failures'][$ip]['locked_until'] ?? 0), (int)($d['accounts'][$user]['locked_until'] ?? 0));
    return max(0, $until - ($now ?? time()));
}

function aegis_mfa_record_failure(string $ip, string $user, ?int $now = null, bool $code = false): int {
    $lk = aegis_mfa_config()['lockout'];
    $now = $now ?? time();
    $max = $code ? (int)$lk['account_threshold'] : 0;
    $remaining = 0;
    aegis_mfa_update_json(aegis_mfa_lockout_path(),
        function ($d) use ($ip, $user, $now, $lk, $max, &$remaining) {
            $e = $d['failures'][$ip] ?? null;
            if (!is_array($e) || $now - (int)($e['first_at'] ?? 0) > $lk['window_seconds']) {
                $e = ['count' => 0, 'first_at' => $now];
            }
            $e['count']++;
            $e['last_at']  = $now;
            $e['username'] = $user;
            if ($e['count'] >= $lk['threshold']) {
                $e['locked_until'] = $now + $lk['lock_seconds'];
                if (!isset($d['history']) || !is_array($d['history'])) $d['history'] = [];
                $d['history'][$ip] = [
                    'count'        => $e['count'],
                    'locked_at'    => $now,
                    'locked_until' => $e['locked_until'],
                    'username'     => $user,
                ];
                $d['history'] = aegis_mfa_history_trim($d['history']);
            }
            $remaining = max(0, $lk['threshold'] - $e['count']);
            $d['failures'][$ip] = $e;
            if (count($d['failures']) > aegis_mfa_failures_max()) {
                unset($d['failures'][$ip]);
                $d['failures'] = aegis_mfa_trim_map($d['failures'], 'last_at', aegis_mfa_failures_max() - 1, $now);
                $d['failures'][$ip] = $e;
            }
            if ($max > 0) {
                $a = is_array($d['accounts'][$user] ?? null) ? $d['accounts'][$user] : [];
                $until = (int)($a['locked_until'] ?? 0);
                if ($until <= $now && ($until > 0 || $now - (int)($a['first_at'] ?? 0) > $lk['lock_seconds'])) {
                    $a = ['count' => 0, 'first_at' => $now];
                }
                $a['count'] = (int)($a['count'] ?? 0) + 1;
                if ($a['count'] >= $max && $until <= $now) $a['locked_until'] = $now + $lk['lock_seconds'];
                $d['accounts'][$user] = $a;
                $remaining = min($remaining, max(0, $max - $a['count']));
            }
            $day = date('Y-m-d', $now);
            if (($d['day']['date'] ?? '') !== $day) $d['day'] = ['date' => $day, 'count' => 0];
            $d['day']['count']++;
            return $d;
        });
    return $remaining;
}

function aegis_mfa_failures_today(?int $now = null): int {
    $day = aegis_mfa_read_json(aegis_mfa_lockout_path())['day'] ?? null;
    if (!is_array($day) || ($day['date'] ?? '') !== date('Y-m-d', $now ?? time())) return 0;
    return max(0, (int)($day['count'] ?? 0));
}

function aegis_mfa_clear_failures(string $ip): bool {
    return aegis_mfa_update_json(aegis_mfa_lockout_path(),
        function ($d) use ($ip) {
            unset($d['failures'][$ip]);
            return $d;
        });
}

function aegis_mfa_prune_lockouts(?int $now = null): bool {
    $lk = aegis_mfa_config()['lockout'];
    $now = $now ?? time();
    return aegis_mfa_update_json(aegis_mfa_lockout_path(),
        function ($d) use ($now, $lk) {
            foreach (($d['failures'] ?? []) as $ip => $e) {
                $locked = (int)($e['locked_until'] ?? 0) > $now;
                $fresh  = $now - (int)($e['last_at'] ?? 0) <= $lk['window_seconds'];
                if (!$locked && !$fresh) unset($d['failures'][$ip]);
            }
            foreach (($d['accounts'] ?? []) as $user => $a) {
                $locked = (int)($a['locked_until'] ?? 0) > $now;
                $fresh  = $now - (int)($a['first_at'] ?? 0) <= $lk['lock_seconds'];
                if (!$locked && !$fresh) unset($d['accounts'][$user]);
            }
            return $d;
        });
}

function aegis_mfa_history_path(): string {
    return aegis_mfa_flash() . '/lockouts.json';
}

function aegis_mfa_history_max(): int {
    return 100;
}

function aegis_mfa_failures_max(): int {
    return 500;
}

function aegis_mfa_trim_map(array $map, string $key, int $max, ?int $lockedAt = null): array {
    $rank = function ($e) use ($key, $lockedAt) {
        return [$lockedAt !== null && (int)($e['locked_until'] ?? 0) > $lockedAt, (int)($e[$key] ?? 0)];
    };
    uasort($map, function ($a, $b) use ($rank) {
        return $rank($b) <=> $rank($a);
    });
    return array_slice($map, 0, $max, true);
}

function aegis_mfa_history_trim(array $entries): array {
    return aegis_mfa_trim_map($entries, 'locked_at', aegis_mfa_history_max());
}

function aegis_mfa_history_merge(array $base, array $add): array {
    foreach ($add as $ip => $e) {
        if (!is_string($ip) || !is_array($e)) continue;
        $have = $base[$ip] ?? null;
        if (!is_array($have) || (int)($e['locked_at'] ?? 0) >= (int)($have['locked_at'] ?? 0)) {
            $base[$ip] = $e;
        }
    }
    return aegis_mfa_history_trim($base);
}

function aegis_mfa_history_ram(): array {
    $d = aegis_mfa_read_json(aegis_mfa_lockout_path());
    $h = $d['history'] ?? null;
    return is_array($h) ? $h : [];
}

function aegis_mfa_history_disk(): array {
    $d = aegis_mfa_read_json(aegis_mfa_history_path());
    $e = $d['entries'] ?? null;
    return is_array($e) ? $e : [];
}

function aegis_mfa_flush_lockout_history(): bool {
    if (empty(aegis_mfa_config()['lockout_history']) || !aegis_mfa_history_ram()) return false;
    return aegis_mfa_update_json(aegis_mfa_history_path(), function ($d) {
        $disk   = is_array($d['entries'] ?? null) ? $d['entries'] : [];
        $merged = aegis_mfa_history_merge($disk, aegis_mfa_history_ram());
        if (json_encode($merged) === json_encode($disk)) return null;
        return ['version' => 1, 'entries' => $merged];
    }, 0600, true);
}

function aegis_mfa_lockout_history(?int $now = null): array {
    $now  = $now ?? time();
    $live = aegis_mfa_read_json(aegis_mfa_lockout_path())['failures'] ?? [];
    $all  = aegis_mfa_history_merge(aegis_mfa_history_disk(), aegis_mfa_history_ram());
    $out = [];
    foreach ($all as $ip => $e) {
        if (!is_array($e)) continue;
        $out[] = [
            'ip'        => (string)$ip,
            'count'     => (int)($e['count'] ?? 0),
            'username'  => is_string($e['username'] ?? null) ? $e['username'] : '',
            'locked_at' => (int)($e['locked_at'] ?? 0),
            'remaining' => max(0, (int)($live[$ip]['locked_until'] ?? 0) - $now),
        ];
    }
    return $out;
}

function aegis_mfa_unlock_ip(string $ip, ?int $now = null): bool {
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) return false;
    $now  = $now ?? time();
    $disk = aegis_mfa_history_disk()[$ip] ?? null;
    return aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) use ($ip, $now, $disk) {
        if (!is_array($d['history'] ?? null)) $d['history'] = [];
        $row = is_array($d['history'][$ip] ?? null) ? $d['history'][$ip] : $disk;
        $who = $d['failures'][$ip]['username'] ?? ($row['username'] ?? null);
        if (is_string($who)) unset($d['accounts'][$who]);
        unset($d['failures'][$ip]);
        if (is_array($row) && (int)($row['locked_until'] ?? 0) > $now) {
            $row['locked_until'] = $now;
            $d['history'][$ip] = $row;
        }
        return $d;
    });
}

function aegis_mfa_unlock_account(string $user): bool {
    $had = false;
    aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) use ($user, &$had) {
        $had = isset($d['accounts'][$user]);
        unset($d['accounts'][$user]);
        return $d;
    });
    return $had;
}

function aegis_mfa_notify_bin(): string {
    $bin = defined('AEGIS_MFA_NOTIFY_BIN') ? AEGIS_MFA_NOTIFY_BIN : '/usr/local/emhttp/webGui/scripts/notify';
    return @is_executable($bin) ? $bin : '';
}

function aegis_mfa_notify(string $subject, string $text, string $level): bool {
    $bin = aegis_mfa_notify_bin();
    if ($bin === '') return false;
    $rc = 1;
    @exec(escapeshellarg($bin)
        . ' -e ' . escapeshellarg('Aegis MFA')
        . ' -s ' . escapeshellarg($subject)
        . ' -d ' . escapeshellarg($text)
        . ' -i ' . escapeshellarg($level) . ' >/dev/null 2>&1', $out, $rc);
    return $rc === 0;
}

function aegis_mfa_account_lock_alert(string $user): bool {
    try {
        if (!aegis_mfa_valid_user($user) || aegis_mfa_notify_bin() === '') return false;
        $due = false;
        aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) use ($user, &$due) {
            if (!empty($d['day']['alerted'][$user])) return null;
            $d['day']['alerted'][$user] = true;
            $due = true;
            return $d;
        });
        if (!$due) return false;
        $lk   = aegis_mfa_config()['lockout'];
        $mins = max(1, (int)ceil($lk['lock_seconds'] / 60));
        $sent = aegis_mfa_notify(
            aegis_mfa_t('Aegis MFA locked the sign-in codes for {user}', ['user' => $user]),
            aegis_mfa_t('{count} wrong codes in {span}, counted across all addresses. Whoever sent them got past the password for {user} first, so change it. Codes for {user} are refused for the next {span}, passkeys still work, and {command} from SSH or the console lifts the lock. The syslog has every attempt with its address. This notice comes once a day per account.', [
                'count'   => (int)$lk['account_threshold'],
                'span'    => aegis_mfa_t($mins === 1 ? '{count} minute' : '{count} minutes', ['count' => $mins]),
                'user'    => $user,
                'command' => "aegis-mfa unlock $user",
            ]),
            'alert');
        if (!$sent) {
            aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) use ($user) {
                unset($d['day']['alerted'][$user]);
                return $d;
            });
        }
        return $sent;
    } catch (\Throwable $e) {
        @error_log('aegis-mfa notify: ' . $e->getMessage());
        return false;
    }
}

function aegis_mfa_forget_lockout(string $ip): bool {
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) return false;
    aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) use ($ip) {
        unset($d['failures'][$ip], $d['history'][$ip]);
        return $d;
    });
    return aegis_mfa_update_json(aegis_mfa_history_path(), function ($d) use ($ip) {
        unset($d['entries'][$ip]);
        return $d;
    }, 0600, true);
}

function aegis_mfa_clear_lockout_history(?int $now = null): int {
    $now  = $now ?? time();
    $live = [];
    $gone = [];
    $drop = function ($rows) use ($now, &$live, &$gone) {
        if (!is_array($rows)) return $rows;
        foreach (array_keys($rows) as $ip) {
            if ((int)($live[$ip]['locked_until'] ?? 0) > $now) continue;
            unset($rows[$ip]);
            $gone[$ip] = true;
        }
        return $rows;
    };
    aegis_mfa_update_json(aegis_mfa_lockout_path(), function ($d) use ($drop, &$live) {
        $live = $d['failures'] ?? [];
        if (isset($d['history'])) $d['history'] = $drop($d['history']);
        return $d;
    });
    aegis_mfa_update_json(aegis_mfa_history_path(), function ($d) use ($drop) {
        if (isset($d['entries'])) $d['entries'] = $drop($d['entries']);
        return $d;
    }, 0600, true);
    return count($gone);
}
