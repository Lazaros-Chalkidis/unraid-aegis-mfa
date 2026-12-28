<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/AegisMfaGate.php';
require_once __DIR__ . '/AegisMfaWebauthn.php';

function aegis_mfa_set_config(array $set): bool {
    $ok = aegis_mfa_update_json(aegis_mfa_flash() . '/config.json',
        function ($c) use ($set) { return array_replace($c, $set); });
    aegis_mfa_config(true);
    return $ok;
}

function aegis_mfa_set_config_key(string $key, $value): bool {
    return aegis_mfa_set_config([$key => $value]);
}

function aegis_mfa_set_enabled(bool $on): bool {
    return aegis_mfa_set_config_key('enabled', $on);
}

function aegis_mfa_enforce_now(?int $now = null): bool {
    return aegis_mfa_set_config_key('enforce_after', $now ?? time());
}

function aegis_mfa_start_dry_run(int $hours = 24, ?int $now = null): bool {
    $now = $now ?? time();
    return aegis_mfa_set_config_key('enforce_after', $now + max(0, $hours) * 3600);
}

function aegis_mfa_grace_max(): int {
    return 90;
}

function aegis_mfa_set_grace_days(int $days): bool {
    if ($days < 0 || $days > aegis_mfa_grace_max()) return false;
    return aegis_mfa_set_config_key('grace_period_days', $days);
}

function aegis_mfa_set_lockout_history(bool $on): bool {
    return aegis_mfa_set_config_key('lockout_history', $on);
}

function aegis_mfa_valid_cidr(string $c): bool {
    $c = trim($c);
    if ($c === '') return false;
    if (strpos($c, '/') === false) return @inet_pton($c) !== false;
    list($ip, $bits) = explode('/', $c, 2);
    $bin = @inet_pton($ip);
    if ($bin === false || $bits === '' || !ctype_digit($bits)) return false;
    $b = (int)$bits;
    return $b >= 0 && $b <= strlen($bin) * 8;
}

function aegis_mfa_cidr_everyone(string $c): bool {
    return aegis_mfa_valid_cidr($c) && preg_match('#/0+$#', trim($c));
}

function aegis_mfa_trust_everyone(): array {
    return array_values(array_filter(aegis_mfa_config()['trust_lan'], function ($c) {
        return is_string($c) && aegis_mfa_cidr_everyone($c);
    }));
}

function aegis_mfa_status(string $patches, ?int $now = null): string {
    if (!aegis_mfa_enabled()) return 'Off';
    if ($patches !== 'full' || in_array('secrets.json', aegis_mfa_unreadable(), true) || aegis_mfa_trust_everyone()) {
        return 'Not protecting';
    }
    return aegis_mfa_enforcing($now) ? 'Protecting' : 'Dry-run';
}

function aegis_mfa_set_trust_lan(array $cidrs): array {
    $accepted = []; $rejected = []; $everyone = [];
    foreach ($cidrs as $c) {
        $c = trim((string)$c);
        if ($c === '') continue;
        if (!aegis_mfa_valid_cidr($c)) $rejected[] = $c;
        elseif (aegis_mfa_cidr_everyone($c)) $everyone[] = $c;
        else $accepted[] = $c;
    }
    $accepted = array_values(array_unique($accepted));
    $ok = aegis_mfa_set_config_key('trust_lan', $accepted);
    return ['ok' => $ok, 'accepted' => $accepted, 'rejected' => $rejected, 'everyone' => array_values(array_unique($everyone))];
}

function aegis_mfa_set_trusted_proxies(array $ips): array {
    $accepted = []; $rejected = [];
    foreach ($ips as $ip) {
        $ip = trim((string)$ip);
        if ($ip === '') continue;
        $bin = @inet_pton($ip);
        if ($bin !== false) $accepted[] = inet_ntop($bin);
        else $rejected[] = $ip;
    }
    $accepted = array_values(array_unique($accepted));
    $ok = !$rejected && aegis_mfa_set_config_key('trusted_proxies', $accepted);
    return ['ok' => $ok, 'accepted' => $accepted, 'rejected' => $rejected];
}

function aegis_mfa_reset_user(string $user, bool $requireReenroll = true, ?int $now = null): bool {
    $now = $now ?? time();
    $ok = aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($sec) use ($user, $requireReenroll, $now) {
            if (!isset($sec['users'][$user])) return null;
            if ($requireReenroll) {
                $seen  = (int)($sec['users'][$user]['seen_at'] ?? 0);
                $wasIn = ($sec['users'][$user]['status'] ?? '') === 'enrolled';
                $sec['users'][$user] = ['status' => 'pending', 'grace_until' => aegis_mfa_grace_until($now)];
                if ($seen > 0 || $wasIn) $sec['users'][$user]['seen_at'] = $seen > 0 ? $seen : $now;
            } else {
                unset($sec['users'][$user]);
            }
            return $sec;
        });
    if ($ok) aegis_mfa_sessions_end($user);
    return $ok;
}

function aegis_mfa_begin_backup_regen(string $user): ?array {
    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    if (($sec['users'][$user]['status'] ?? '') !== 'enrolled') return null;
    if (!aegis_mfa_session_ensure()) return null;
    list($plain, $hashed) = aegis_mfa_generate_backup_codes(10);
    $_SESSION['aegis_mfa_regen'] = [
        'user'    => $user,
        'plain'   => $plain,
        'hashed'  => $hashed,
        'started' => time(),
    ];
    return $plain;
}

function aegis_mfa_regen_state(?int $now = null): ?array {
    $r = $_SESSION['aegis_mfa_regen'] ?? null;
    if (!is_array($r) || empty($r['plain'])) return null;

    $user = aegis_mfa_current_user();
    if ($user === '' || ($r['user'] ?? '') !== $user) return null;

    $stale = ($now ?? time()) - (int)($r['started'] ?? 0) > 1800;
    if ($stale || aegis_mfa_user_status($user) !== 'enrolled') {
        unset($_SESSION['aegis_mfa_regen']);
        return null;
    }
    return $r;
}

function aegis_mfa_cancel_backup_regen(): void {
    unset($_SESSION['aegis_mfa_regen']);
}

function aegis_mfa_commit_backup_regen(string $confirm): array {
    $r = aegis_mfa_regen_state();
    if ($r === null) return ['ok' => false, 'reason' => 'no_regen'];

    $norm = aegis_mfa_backup_code_norm($confirm);
    $used = -1;
    foreach ($r['plain'] as $i => $c) {
        if (aegis_mfa_backup_code_norm($c) === $norm) { $used = $i; break; }
    }
    if ($used < 0) return ['ok' => false, 'reason' => 'bad_confirm'];

    $user = $r['user'];
    $wrote = false;
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($s) use ($user, $r, $used, &$wrote) {
            if (($s['users'][$user]['status'] ?? '') !== 'enrolled') return $s;
            $s['users'][$user]['backup_codes']      = $r['hashed'];
            $s['users'][$user]['backup_codes_used'] = [$used];
            $wrote = true;
            return $s;
        });
    if (!$wrote) return ['ok' => false, 'reason' => 'not_enrolled'];

    unset($_SESSION['aegis_mfa_regen']);
    return ['ok' => true];
}

function aegis_mfa_set_webauthn_address(string $origin, bool $assumeHttps): bool {
    if (trim($origin) !== '' && !aegis_mfa_webauthn_valid_origin($origin)) return false;
    return aegis_mfa_set_config([
        'webauthn_rp_origin'    => aegis_mfa_webauthn_normalize_origin($origin),
        'webauthn_assume_https' => $assumeHttps,
    ]);
}

function aegis_mfa_begin_totp_add(string $user): ?array {
    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    if (($sec['users'][$user]['status'] ?? '') !== 'enrolled') return null;
    if (!aegis_mfa_session_ensure()) return null;
    $secret = aegis_totp_generate_secret();
    $_SESSION['aegis_mfa_totp_add'] = ['user' => $user, 'secret' => $secret, 'started' => time()];
    return ['secret' => $secret, 'uri' => aegis_totp_uri($secret, $user . '@' . aegis_mfa_server_name(), 'Aegis MFA')];
}

function aegis_mfa_totp_add_state(?int $now = null): ?array {
    $r = $_SESSION['aegis_mfa_totp_add'] ?? null;
    if (!is_array($r) || empty($r['secret'])) return null;
    $user = aegis_mfa_current_user();
    if ($user === '' || ($r['user'] ?? '') !== $user) return null;
    $stale = ($now ?? time()) - (int)($r['started'] ?? 0) > 1800;
    if ($stale || aegis_mfa_user_status($user) !== 'enrolled') {
        unset($_SESSION['aegis_mfa_totp_add']);
        return null;
    }
    return $r;
}

function aegis_mfa_cancel_totp_add(): void {
    unset($_SESSION['aegis_mfa_totp_add']);
}

function aegis_mfa_commit_totp_add(string $code): array {
    $r = aegis_mfa_totp_add_state();
    if ($r === null) return ['ok' => false, 'reason' => 'no_totp_add'];
    $step = aegis_totp_verify_step($r['secret'], $code, 1);
    if ($step === false) return ['ok' => false, 'reason' => 'bad_code'];

    $user = $r['user'];
    $wrote = false;
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($s) use ($user, $r, $step, &$wrote) {
            if (($s['users'][$user]['status'] ?? '') !== 'enrolled') return $s;
            $s['users'][$user]['secret']    = $r['secret'];
            $s['users'][$user]['algorithm'] = 'SHA1';
            $s['users'][$user]['digits']    = 6;
            $s['users'][$user]['period']    = 30;
            $s['users'][$user]['last_step'] = $step;
            $wrote = true;
            return $s;
        });
    if (!$wrote) return ['ok' => false, 'reason' => 'not_enrolled'];

    unset($_SESSION['aegis_mfa_totp_add']);
    return ['ok' => true];
}

function aegis_mfa_passkey_label(string $label): string {
    $label = trim((string)preg_replace('/[^\p{L}\p{M}\p{N}\p{P}\p{S}]+/u', ' ', $label));
    if ($label === aegis_mfa_t('Passkey')) return 'Passkey';
    return $label !== '' && preg_match('/^.{1,60}/u', $label, $m) ? rtrim($m[0]) : 'Passkey';
}

function aegis_mfa_passkey_name($pk): string {
    $label = $pk['label'] ?? null;
    return is_string($label) && $label !== 'Passkey' ? $label : aegis_mfa_t('Passkey');
}

function aegis_mfa_add_passkey(string $user, array $credentialResponse, string $expectedOrigin, string $label = ''): array {
    $challenge = aegis_webauthn_take_challenge($user, 'register');
    if ($challenge === null) return ['ok' => false, 'reason' => 'challenge_expired'];

    $r = aegis_webauthn_verify_registration($credentialResponse, $challenge, $expectedOrigin, aegis_mfa_webauthn_rp_id());
    if (!($r['ok'] ?? false)) return $r;

    $entry = [
        'id'           => aegis_webauthn_b64url_encode($r['credential_id']),
        'public_key'   => $r['public_key'],
        'sign_count'   => $r['sign_count'],
        'created_at'   => time(),
        'last_used_at' => null,
        'label'        => aegis_mfa_passkey_label($label),
    ];
    $added = false;
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($s) use ($user, $entry, &$added) {
            if (($s['users'][$user]['status'] ?? '') !== 'enrolled') return $s;
            $list = $s['users'][$user]['passkeys'] ?? [];
            if (!is_array($list)) $list = [];
            $list[] = $entry;
            $s['users'][$user]['passkeys'] = $list;
            $added = true;
            return $s;
        });
    return $added ? ['ok' => true] : ['ok' => false, 'reason' => 'not_enrolled'];
}

function aegis_mfa_remove_passkey(string $user, string $credentialIdB64Url): array {
    $reason = 'not_found';
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($s) use ($user, $credentialIdB64Url, &$reason) {
            $rec = $s['users'][$user] ?? null;
            if (!is_array($rec) || ($rec['status'] ?? '') !== 'enrolled') { $reason = 'not_enrolled'; return null; }
            $list = is_array($rec['passkeys'] ?? null) ? $rec['passkeys'] : [];
            $new = array_values(array_filter($list, function ($pk) use ($credentialIdB64Url) {
                return !(is_array($pk) && ($pk['id'] ?? '') === $credentialIdB64Url);
            }));
            if (count($new) === count($list)) { $reason = 'not_found'; return null; }
            if (empty($rec['secret']) && count($new) === 0) { $reason = 'last_factor'; return null; }
            $s['users'][$user]['passkeys'] = $new;
            $reason = null;
            return $s;
        });
    return ['ok' => $reason === null, 'reason' => $reason];
}

function aegis_mfa_rename_passkey(string $user, string $credentialIdB64Url, string $label): bool {
    $label = aegis_mfa_passkey_label($label);
    $wrote = false;
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($s) use ($user, $credentialIdB64Url, $label, &$wrote) {
            if (($s['users'][$user]['status'] ?? '') !== 'enrolled') return null;
            $list = $s['users'][$user]['passkeys'] ?? null;
            if (!is_array($list)) return null;
            foreach ($list as $i => $pk) {
                if (is_array($pk) && ($pk['id'] ?? '') === $credentialIdB64Url) {
                    $s['users'][$user]['passkeys'][$i]['label'] = $label;
                    $wrote = true;
                    break;
                }
            }
            return $wrote ? $s : null;
        });
    return $wrote;
}

function aegis_mfa_admin_summary(?callable $getent = null, ?int $now = null): array {
    $now = $now ?? time();
    $cfg = aegis_mfa_config(true);
    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json') ?? ['users' => []];
    $lock = aegis_mfa_read_json(aegis_mfa_lockout_path()) ?? ['failures' => []];

    $users = []; $enrolled = 0; $pending = 0; $seenCount = 0;
    foreach (aegis_mfa_unraid_users($getent) as $u) {
        $status = aegis_mfa_user_status($u, $now);
        $rec    = $sec['users'][$u] ?? [];
        $seen   = (int)($rec['seen_at'] ?? 0) > 0 || $status === 'enrolled';

        if ($seen) {
            $seenCount++;
            if ($status === 'enrolled') $enrolled++;
            if ($status === 'pending' || $status === 'locked') $pending++;
        }
        $userPasskeys = is_array($rec['passkeys'] ?? null) ? $rec['passkeys'] : [];
        $acct = is_array($lock['accounts'][$u] ?? null) ? $lock['accounts'][$u] : [];
        $users[] = [
            'name'             => $u,
            'status'           => $status,
            'seen'             => $seen,
            'backup_remaining' => aegis_mfa_backup_codes_remaining($u),
            'enrolled_at'      => $rec['enrolled_at'] ?? null,
            'grace_until'      => $rec['grace_until'] ?? null,
            'has_totp'         => !empty($rec['secret']),
            'passkeys'         => $userPasskeys,
            'codes_wait'       => max(0, (int)($acct['locked_until'] ?? 0) - $now),
            'codes_failed'     => (int)($acct['count'] ?? 0),
        ];
    }

    $lockedIps = 0;
    foreach (($lock['failures'] ?? []) as $ip => $e) {
        if ((int)($e['locked_until'] ?? 0) > $now) $lockedIps++;
    }
    $failuresToday = aegis_mfa_failures_today($now);

    return [
        'enabled'        => aegis_mfa_enabled(),
        'enforcing'      => aegis_mfa_enforcing($now),
        'enforce_after'  => (int)$cfg['enforce_after'],
        'dry_run'        => aegis_mfa_enabled() && !aegis_mfa_enforcing($now),
        'trust_lan'      => $cfg['trust_lan'],
        'trust_everyone' => aegis_mfa_trust_everyone(),

        'client_ip'      => aegis_mfa_client_ip(),
        'client_trusted' => aegis_mfa_client_ip() !== '' && aegis_mfa_ip_trusted(aegis_mfa_client_ip()),
        'trusted_proxies'=> $cfg['trusted_proxies'],
        'grace_days'     => (int)$cfg['grace_period_days'],
        'enrolled'       => $enrolled,
        'pending'        => $pending,
        'total_users'    => $seenCount,
        'listed_users'   => count($users),
        'locked_ips'     => $lockedIps,
        'failures_today' => $failuresToday,
        'history_on'     => !empty($cfg['lockout_history']),
        'history'        => aegis_mfa_lockout_history($now),
        'users'          => $users,

        'webauthn_configured'     => aegis_mfa_webauthn_configured(),
        'webauthn_available'      => aegis_mfa_webauthn_available(),
        'webauthn_rp_origin'      => aegis_mfa_webauthn_rp_origin(),
        'webauthn_current_origin' => aegis_mfa_webauthn_current_origin(),
        'webauthn_assume_https'   => !empty($cfg['webauthn_assume_https']),
    ];
}
