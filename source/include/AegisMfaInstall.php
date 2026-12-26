<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/AegisMfaHelpers.php';

function aegis_mfa_emhttp(): string {
    return defined('AEGIS_MFA_EMHTTP') ? AEGIS_MFA_EMHTTP : '/usr/local/emhttp';
}

function aegis_mfa_gate_path(): string {
    return defined('AEGIS_MFA_GATE_PATH')
        ? AEGIS_MFA_GATE_PATH
        : '/usr/local/emhttp/plugins/aegis.mfa/include/AegisMfaGate.php';
}

function aegis_mfa_patch_specs(): array {
    $gate = aegis_mfa_gate_path();

    $authAnchor =
        "    session_write_close();\n" .
        "    http_response_code(200);\n" .
        "    exit;";
    $authHook =
        "    // AEGIS_MFA_HOOK_BEGIN\n" .
        "    \$aegis_gate = '$gate';\n" .
        "    if (is_file(\$aegis_gate)) {\n" .
        "      try {\n" .
        "        require_once \$aegis_gate;\n" .
        "        if (function_exists('aegis_mfa_passed') && aegis_mfa_passed() === false) {\n" .
        "          session_write_close();\n" .
        "          http_response_code(401);\n" .
        "          exit;\n" .
        "        }\n" .
        "      } catch (\\Throwable \$e) { /* fail-open */ }\n" .
        "    }\n" .
        "    // AEGIS_MFA_HOOK_END";

    $loginAnchor = "    if (\$_SESSION && !empty(\$_SESSION['unraid_user'])) {";
    $loginHook =
        "    // AEGIS_MFA_HOOK_BEGIN\n" .
        "    \$aegis_gate = '$gate';\n" .
        "    if (is_file(\$aegis_gate)) {\n" .
        "        try {\n" .
        "            require_once \$aegis_gate;\n" .
        "            if (function_exists('aegis_mfa_passed') && aegis_mfa_passed() === false) {\n" .
        "                include dirname(\$aegis_gate, 2) . '/challenge.view.php';\n" .
        "                exit;\n" .
        "            }\n" .
        "        } catch (\\Throwable \$e) { /* fail-open */ }\n" .
        "    }\n" .
        "    // AEGIS_MFA_HOOK_END";

    $holdAnchor = "        \$_SESSION['unraid_user'] = \$username;";
    $holdHook =
        "        // AEGIS_MFA_HOLD_BEGIN\n" .
        "        \$aegis_gate = '$gate';\n" .
        "        if (is_file(\$aegis_gate)) {\n" .
        "            try {\n" .
        "                require_once \$aegis_gate;\n" .
        "                if (function_exists('aegis_mfa_hold_session')) aegis_mfa_hold_session();\n" .
        "            } catch (\\Throwable \$e) {}\n" .
        "        }\n" .
        "        // AEGIS_MFA_HOLD_END";

    return [
        'auth' => [
            'path'    => aegis_mfa_emhttp() . '/auth-request.php',
            'edits'   => [
                ['anchor' => $authAnchor, 'hook' => $authHook, 'position' => 'before'],
            ],
            'require' => ['$_SESSION["unraid_login"]', 'session_start()', 'http_response_code'],
            'forbid'  => ['AEGIS_MFA_HOOK', 'AEGIS_MFA_HOLD'],
        ],
        'login' => [
            'path'    => aegis_mfa_emhttp() . '/webGui/include/.login.php',
            'edits'   => [
                ['anchor' => $loginAnchor, 'hook' => $loginHook, 'position' => 'before'],
                ['anchor' => $holdAnchor,  'hook' => $holdHook,  'position' => 'after'],
            ],
            'require' => ["\$_SESSION['unraid_user']", 'session_start()', '$start_page'],
            'forbid'  => ['AEGIS_MFA_HOOK', 'AEGIS_MFA_HOLD'],
        ],
    ];
}

function aegis_mfa_file_sha(string $path): ?string {
    if (!is_file($path)) return null;
    $h = @hash_file('sha256', $path);
    return $h === false ? null : $h;
}

function aegis_mfa_hook_blocks(string $text): array {
    preg_match_all('/AEGIS_MFA_(HOOK|HOLD)_BEGIN.*?AEGIS_MFA_\1_END/s', $text, $m);
    return $m[0];
}

function aegis_mfa_is_patched(string $path): bool {
    if (!is_file($path)) return false;
    $c = @file_get_contents($path);
    return $c !== false && (bool)aegis_mfa_hook_blocks($c);
}

function aegis_mfa_hook_current(array $spec): bool {
    $c = @file_get_contents($spec['path']);
    if ($c === false) return false;
    $have = aegis_mfa_hook_blocks($c);
    $want = [];
    foreach ($spec['edits'] as $e) {
        $want = array_merge($want, aegis_mfa_hook_blocks($e['hook']));
    }
    sort($have);
    sort($want);
    return $want && $have === $want;
}

function aegis_mfa_hold_stamp(bool $on): void {
    $stamp = aegis_mfa_state() . '/hold.ready';
    if (!$on) {
        @unlink($stamp);
        return;
    }
    if (is_file($stamp)) return;
    @mkdir(dirname($stamp), 0700, true);
    @file_put_contents($stamp, (string)time());
    @chmod($stamp, 0600);
}

function aegis_mfa_php_cli(): string {
    static $bin = null;
    if ($bin !== null) return $bin;
    if (defined('AEGIS_MFA_PHP_BIN')) return $bin = AEGIS_MFA_PHP_BIN;
    if (PHP_SAPI === 'cli' && PHP_BINARY !== '') return $bin = PHP_BINARY;
    foreach (['/usr/bin/php', '/usr/local/bin/php'] as $p) {
        if (@is_executable($p)) return $bin = $p;
    }
    if (PHP_BINARY !== '' && strpos(basename(PHP_BINARY), 'fpm') === false) {
        return $bin = PHP_BINARY;
    }
    return $bin = 'php';
}

function aegis_mfa_php_lint(string $path): bool {
    $out = []; $code = 1;
    @exec(escapeshellarg(aegis_mfa_php_cli()) . ' -l ' . escapeshellarg($path) . ' 2>/dev/null', $out, $code);
    return $code === 0;
}

function aegis_mfa_may_patch(string $path): bool {
    if (aegis_mfa_is_patched($path)) return true;
    $spec = null;
    foreach (aegis_mfa_patch_specs() as $s) {
        if ($s['path'] === $path) { $spec = $s; break; }
    }
    if ($spec === null) return false;
    return aegis_mfa_structure_ok($spec) === '';
}

function aegis_mfa_structure_ok(array $spec): string {
    $path = $spec['path'];
    if (!is_file($path)) return 'missing';
    $c = @file_get_contents($path);
    if ($c === false) return 'unreadable';

    foreach (($spec['forbid'] ?? []) as $bad) {
        if (strpos($c, $bad) !== false) return 'already_patched';
    }

    foreach (($spec['require'] ?? []) as $sig) {
        if (strpos($c, $sig) === false) return 'signature_missing';
    }

    foreach ($spec['edits'] as $e) {
        $n = substr_count($c, $e['anchor']);
        if ($n === 0) return 'anchor_missing';
        if ($n > 1)  return 'anchor_ambiguous';
    }

    if (!aegis_mfa_php_lint($path)) return 'invalid_php';

    return '';
}

function aegis_mfa_patch_file(array $spec): bool {
    $path = $spec['path'];
    if (aegis_mfa_is_patched($path)) return true;
    if (!is_file($path)) return false;

    $orig = @file_get_contents($path);
    if ($orig === false) return false;

    $patched = $orig;
    foreach ($spec['edits'] as $e) {
        if (substr_count($orig, $e['anchor']) !== 1) return false;
        $replacement = ($e['position'] ?? 'before') === 'after'
            ? $e['anchor'] . "\n" . $e['hook']
            : $e['hook'] . "\n" . $e['anchor'];
        $patched = str_replace($e['anchor'], $replacement, $patched);
    }

    $tmp = $path . '.aegis-tmp';
    if (@file_put_contents($tmp, $patched) === false) { @unlink($tmp); return false; }
    @chmod($tmp, fileperms($path) & 07777);
    @chown($tmp, fileowner($path));
    @chgrp($tmp, filegroup($path));

    if (!aegis_mfa_php_lint($tmp)) {
        @unlink($tmp);
        @error_log("aegis-mfa: patched copy of $path failed php -l, original untouched");
        return false;
    }

    $bak = $path . '.aegis-bak';
    if (@file_put_contents($bak, $orig) === false) { @unlink($tmp); return false; }
    if (!@rename($tmp, $path)) { @unlink($tmp); @unlink($bak); return false; }
    return true;
}

function aegis_mfa_unpatch_file(array $spec): bool {
    $path = $spec['path'];
    if (!is_file($path)) return true;
    if (!aegis_mfa_is_patched($path)) { @unlink($path . '.aegis-bak'); return true; }

    $c = @file_get_contents($path);
    if ($c === false) return false;

    $trailing = '/[ \t]*\/\/ AEGIS_MFA_(HOOK|HOLD)_BEGIN.*?\/\/ AEGIS_MFA_\1_END\n/s';
    $leading  = '/\n[ \t]*\/\/ AEGIS_MFA_(HOOK|HOLD)_BEGIN.*?\/\/ AEGIS_MFA_\1_END/s';
    $clean = preg_replace($trailing, '', $c);
    if ($clean !== null) $clean = preg_replace($leading, '', $clean);
    if ($clean === null || $clean === $c || aegis_mfa_hook_blocks($clean)) return false;

    $tmp = $path . '.aegis-tmp';
    if (@file_put_contents($tmp, $clean) === false) { @unlink($tmp); return false; }
    @chmod($tmp, fileperms($path) & 07777);
    @chown($tmp, fileowner($path));
    @chgrp($tmp, filegroup($path));

    if (!aegis_mfa_php_lint($tmp)) {
        @unlink($tmp);
        @error_log("aegis-mfa: unpatch of $path failed php -l, left patched");
        return false;
    }
    if (!@rename($tmp, $path)) { @unlink($tmp); return false; }
    @unlink($path . '.aegis-bak');
    return true;
}

function aegis_mfa_login_files_ok(): bool {
    static $ok = null;
    if ($ok !== null) return $ok;
    try {
        foreach (['Gate', 'Enroll', 'Shell'] as $f) @require_once __DIR__ . "/AegisMfa$f.php";
    } catch (\Throwable $e) {
        return $ok = false;
    }
    $last = ['aegis_mfa_clear_lockout_history', 'aegis_totp_uri', 'aegis_mfa_webauthn_record_use',
             'aegis_mfa_backup_codes_remaining', 'aegis_mfa_consume_bypass_token', 'aegis_mfa_shell_close'];
    $page = (string)@file_get_contents(__DIR__ . '/../challenge.view.php');
    return $ok = array_filter($last, 'function_exists') === $last
        && strpos($page, 'aegis_mfa_shell_close($amfaFoot);') !== false;
}

function aegis_mfa_wizard_files_ok(): bool {
    static $ok = null;
    if ($ok !== null) return $ok;
    try {
        @require_once __DIR__ . '/AegisMfaQr.php';
    } catch (\Throwable $e) {
        return $ok = false;
    }
    $page = (string)@file_get_contents(__DIR__ . '/setup.php');
    return $ok = function_exists('aegis_qr_svg') && class_exists('QRBitBuffer', false)
        && strpos($page, 'aegis_mfa_shell_close();') !== false;
}

function aegis_mfa_files_ok(): bool {
    return aegis_mfa_login_files_ok()
        && (aegis_mfa_user_status('root') === 'enrolled' || aegis_mfa_wizard_files_ok());
}

function aegis_mfa_install(): array {
    if (!aegis_mfa_files_ok()) {
        aegis_mfa_uninstall();
        return ['ok' => false, 'reason' => 'plugin_files', 'state' => 'unpatched'];
    }
    $specs = aegis_mfa_patch_specs();

    foreach ($specs as $spec) {
        if (aegis_mfa_is_patched($spec['path']) && !aegis_mfa_hook_current($spec)) {
            @error_log('aegis-mfa: stale hook in ' . $spec['path'] . ', refreshing');
            aegis_mfa_unpatch_file($spec);
        }
    }

    foreach ($specs as $k => $spec) {
        if (aegis_mfa_is_patched($spec['path'])) continue;
        $why = aegis_mfa_structure_ok($spec);
        if ($why !== '') {

            aegis_mfa_uninstall();
            return ['ok' => false, 'reason' => "$why:$k", 'state' => 'unpatched'];
        }
    }

    foreach ($specs as $k => $spec) {
        if (!aegis_mfa_patch_file($spec)) {
            aegis_mfa_uninstall();
            return ['ok' => false, 'reason' => "patch_failed:$k", 'state' => 'unpatched'];
        }
    }

    $current = true;
    foreach ($specs as $spec) {
        if (!aegis_mfa_hook_current($spec)) $current = false;
    }
    aegis_mfa_hold_stamp($current);
    return ['ok' => true, 'reason' => 'patched', 'state' => 'patched'];
}

function aegis_mfa_uninstall(): array {
    aegis_mfa_hold_stamp(false);
    $ok = true;
    foreach (aegis_mfa_patch_specs() as $spec) {
        if (!aegis_mfa_unpatch_file($spec)) $ok = false;
    }
    return ['ok' => $ok, 'state' => $ok ? 'unpatched' : 'partial'];
}

function aegis_mfa_reconcile_patches(int $idle = 0): array {
    if (!aegis_mfa_enabled()) {
        $res = aegis_mfa_uninstall() + ['action' => 'disabled'];
    } else {
        $res = aegis_mfa_install();
        $res['action'] = 'enabled';
    }
    $res['sessions'] = aegis_mfa_sessions_sync($idle);
    return $res;
}

function aegis_mfa_switch_on(?callable $getent = null): array {
    $res = ['ok' => false, 'reason' => '', 'flag_removed' => false, 'added' => [],
            'sessions' => ['held' => 0, 'released' => 0]];
    $wasOn = aegis_mfa_enabled();
    $r = aegis_mfa_install();
    if (!$r['ok']) {
        aegis_mfa_sessions_sync();
        $res['reason'] = (string)$r['reason'];
        return $res;
    }
    $saved = aegis_mfa_update_json(aegis_mfa_flash() . '/config.json', function ($c) {
        $c['enabled'] = true;
        if ((int)($c['enforce_after'] ?? 0) === 0) $c['enforce_after'] = time() + 86400;
        return $c;
    });
    aegis_mfa_config(true);
    $flag = aegis_mfa_flash() . '/DISABLE.flag';
    if ($saved && is_file($flag)) $res['flag_removed'] = @unlink($flag);
    $res['ok'] = $saved && !is_file($flag);
    if (!$res['ok']) {
        aegis_mfa_reconcile_patches();
        return $res;
    }
    $res['added'] = aegis_mfa_sync_users($getent, null, !$wasOn)['added'];
    $res['sessions'] = aegis_mfa_sessions_sync();
    return $res;
}

function aegis_mfa_session_file_swap(string $path, string $from, string $to, callable $if): bool {
    if (strlen($from) !== strlen($to)) return false;
    $fp = @fopen($path, 'r+');
    if ($fp === false) return false;
    $done = false;
    if (flock($fp, LOCK_EX | LOCK_NB)) {
        $stat = fstat($fp);
        $raw  = stream_get_contents($fp);
        if (is_string($raw) && strpos($raw, $from) !== false && $if($raw)) {
            $done = rewind($fp) && fwrite($fp, str_replace($from, $to, $raw)) === strlen($raw);
            fflush($fp);
            if (is_array($stat)) @touch($path, $stat['mtime'], $stat['atime']);
        }
        flock($fp, LOCK_UN);
    }
    fclose($fp);
    return $done;
}

function aegis_mfa_sessions_hold_due(int $idle = 0, ?int $now = null): int {
    $now = $now ?? time();
    if (!aegis_mfa_enabled() || !aegis_mfa_enforcing($now)) return 0;
    $status = [];
    $due = function (string $raw) use ($now, &$status): bool {
        $s = aegis_mfa_session_decode($raw);
        $user = $s['unraid_user'] ?? null;
        if (empty($s['unraid_login']) || !is_string($user) || $user === '') return false;
        $status[$user] = $status[$user] ?? aegis_mfa_user_status($user, $now);
        if ($status[$user] !== 'enrolled' && $status[$user] !== 'locked') return false;
        $m = $s['aegis_mfa'] ?? null;
        if (is_array($m) && !empty($m['verified']) && ($m['user'] ?? '') === $user) return false;
        $ip = $s[aegis_mfa_trust_key()] ?? null;
        return !(is_string($ip) && aegis_mfa_ip_trusted($ip));
    };
    $n = 0;
    foreach (aegis_mfa_session_files() as $p) {
        if ($idle > 0 && $now - (int)@filemtime($p) < $idle) continue;
        if (aegis_mfa_session_file_swap($p, 'unraid_user', aegis_mfa_hold_key(), $due)) $n++;
    }
    return $n;
}

function aegis_mfa_sessions_release(): int {
    $free = function (string $raw): bool {
        return strpos($raw, 'unraid_user') === false;
    };
    $n = 0;
    foreach (aegis_mfa_session_files() as $p) {
        if (aegis_mfa_session_file_swap($p, aegis_mfa_hold_key(), 'unraid_user', $free)) $n++;
    }
    return $n;
}

function aegis_mfa_sessions_sync(int $idle = 0): array {
    $guarded = aegis_mfa_enabled()
        && aegis_mfa_patch_state()['state'] === 'full'
        && aegis_mfa_hold_ready();
    return $guarded
        ? ['held' => aegis_mfa_sessions_hold_due($idle), 'released' => 0]
        : ['held' => 0, 'released' => aegis_mfa_sessions_release()];
}

function aegis_mfa_patch_state(): array {
    $patched = 0; $total = 0;
    foreach (aegis_mfa_patch_specs() as $spec) {
        $total++;
        if (aegis_mfa_is_patched($spec['path'])) $patched++;
    }
    $state = ($patched === 0) ? 'none' : (($patched === $total) ? 'full' : 'partial');
    return ['patched' => $patched, 'total' => $total, 'state' => $state];
}

function aegis_mfa_notify_patch_state(): void {
    try {
        if (aegis_mfa_notify_bin() === '') return;
        $stamp   = aegis_mfa_state() . '/notify.stamp';
        $enabled = aegis_mfa_enabled();
        $full    = aegis_mfa_patch_state()['state'] === 'full';
        $bad     = aegis_mfa_unreadable();
        $lost    = in_array('secrets.json', $bad, true);
        $blind   = in_array('config.json', $bad, true);

        if ($blind || ($enabled && (!$full || $lost))) {
            if (is_file($stamp)) return;
            $why = aegis_mfa_t('MFA is enabled but the login patches are not active, so password-only login is in effect (fail-open). This usually follows an Unraid update that restructured the login files. Check Settings > Aegis MFA Settings and the syslog for aegis-mfa entries.');
            if (!aegis_mfa_files_ok()) $why = aegis_mfa_t('MFA is enabled but files of the plugin are missing or damaged, so password-only login is in effect (fail-open). A reboot unpacks them again. If this comes back, remove the plugin and install it again, enrolments are kept.');
            if ($full) $why = aegis_mfa_t('MFA is enabled but {file} on the flash drive cannot be read, so password-only login is in effect (fail-open). The file was left as it is. Fix it or remove it, then check Settings > Aegis MFA Settings.', ['file' => 'secrets.json']);
            if ($blind) $why = aegis_mfa_t('{file} on the flash drive cannot be read, so MFA counts as switched off and password-only login is in effect (fail-open). The file was left as it is. Fix it or remove it, then check Settings > Aegis MFA Settings.', ['file' => 'config.json']);
            if (!aegis_mfa_notify(aegis_mfa_t('Aegis MFA is not protecting logins'), $why, 'alert')) return;
            @mkdir(dirname($stamp), 0700, true);
            @file_put_contents($stamp, (string)time());
            @chmod($stamp, 0600);
            return;
        }
        if (!is_file($stamp)) return;
        if (!$enabled || aegis_mfa_notify(aegis_mfa_t('Aegis MFA protection restored'), aegis_mfa_t('The problem is gone and 2FA is enforced as configured again.'), 'normal')) {
            @unlink($stamp);
        }
    } catch (\Throwable $e) {
        @error_log('aegis-mfa notify: ' . $e->getMessage());
    }
}

function aegis_mfa_preflight(): array {
    $checks = [];
    $add = function (string $name, bool $ok, string $detail = '') use (&$checks) {
        $checks[] = ['name' => $name, 'ok' => $ok, 'detail' => $detail];
    };

    $probe = tempnam(sys_get_temp_dir(), 'amfa-lint');
    @file_put_contents($probe, "<?php\n");
    $add('php_lint_works', aegis_mfa_php_lint($probe), aegis_mfa_php_cli());
    @unlink($probe);

    $ver = '';
    if (is_readable('/etc/unraid-version')) {
        $raw = (string)@file_get_contents('/etc/unraid-version');
        if (preg_match('/^version="([^"]+)"/m', $raw, $m)) $ver = $m[1];
    }
    if ($ver === '') {
        $add('unraid_version', true, 'unreadable (fine on a test box)');
    } else {
        $add('unraid_version', version_compare($ver, '7.3.1', '>='), $ver);
    }

    $whole = aegis_mfa_login_files_ok() && aegis_mfa_wizard_files_ok();
    $add('plugin_files', $whole, $whole ? 'complete' : 'missing or damaged');

    $vanilla = [];
    foreach (aegis_mfa_patch_specs() as $spec) {
        $base = basename($spec['path']);
        if (aegis_mfa_is_patched($spec['path'])) {
            $add("structure:$base", true, 'already patched (rehearsal skipped)');
            continue;
        }
        $r = aegis_mfa_structure_ok($spec);
        $add("structure:$base", $r === '', $r === '' ? 'vanilla, anchor ok' : $r);
        if ($r === '') $vanilla[] = $spec;
    }

    $liveBefore = [];
    foreach (aegis_mfa_patch_specs() as $spec) {
        $liveBefore[$spec['path']] = @md5_file($spec['path']);
    }
    $tmp = sys_get_temp_dir() . '/aegis-mfa-preflight-' . getmypid() . '-' . bin2hex(random_bytes(6));
    if (!@mkdir($tmp, 0700, true) || !is_dir($tmp) || is_link($tmp)) {
        $add('rehearsal', false, 'could not create a private temp dir');
        $vanilla = [];
    }
    foreach ($vanilla as $spec) {
        $base = basename($spec['path']);
        $copy = $tmp . '/' . $base;
        $step = '';
        if (!@copy($spec['path'], $copy)) $step = 'copy';
        $c = $spec; $c['path'] = $copy;
        if ($step === '' && !aegis_mfa_patch_file($c))    $step = 'patch';
        if ($step === '' && !aegis_mfa_is_patched($copy)) $step = 'marker';
        if ($step === '' && !aegis_mfa_unpatch_file($c))  $step = 'unpatch';
        if ($step === '' && md5_file($copy) !== $liveBefore[$spec['path']]) $step = 'restore_diff';
        $add("rehearsal:$base", $step === '',
            $step === '' ? 'patch, lint, unpatch, byte-identical' : "failed at: $step");
    }
    foreach (array_diff(@scandir($tmp) ?: [], ['.', '..']) as $f) @unlink($tmp . '/' . $f);
    @rmdir($tmp);
    $untouched = true;
    foreach ($liveBefore as $p => $sum) {
        if (@md5_file($p) !== $sum) $untouched = false;
    }
    $add('live_untouched', $untouched, 'live files identical before and after');

    $flash = aegis_mfa_flash();
    $p = $flash . '/.preflight-probe';
    $w = @file_put_contents($p, '1') !== false; @unlink($p);
    $add('flash_writable', $w, $flash);
    $state = aegis_mfa_state();
    @mkdir($state, 0700, true);
    $p = $state . '/.preflight-probe';
    $w = @file_put_contents($p, '1') !== false; @unlink($p);
    $add('state_writable', $w, $state);

    $add('disable_flag', true, is_file($flash . '/DISABLE.flag') ? 'present, enabling removes it' : 'absent');

    $add('notify_script', true,
        aegis_mfa_notify_bin() !== '' ? 'found' : 'missing (alerts disabled, fine on a test box)');

    $ok = true;
    foreach ($checks as $c) { if (!$c['ok']) { $ok = false; break; } }
    return ['ok' => $ok, 'checks' => $checks];
}

