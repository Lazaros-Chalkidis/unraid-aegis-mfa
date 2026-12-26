<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/AegisMfaTotp.php';
require_once __DIR__ . '/AegisMfaHelpers.php';
require_once __DIR__ . '/AegisMfaWebauthn.php';

function aegis_mfa_passed(): bool {
    try {

        $user = aegis_mfa_current_user();
        if ($user === '') return true;

        $state = aegis_mfa_hold_sync($user);
        if ($state === 'open') return true;

        if (aegis_mfa_request_is_setup() || aegis_mfa_request_is_webauthn_endpoint()) return true;

        if ($state === 'due') return false;

        $amfaPrompt = aegis_mfa_request_is_navigation()
            || (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['aegis_mfa_code']));
        return aegis_mfa_session_nudged() || !$amfaPrompt;

    } catch (\Throwable $e) {

        @error_log('aegis-mfa gate: ' . $e->getMessage());
        try { aegis_mfa_hold_release(); } catch (\Throwable $e2) {}
        return true;
    }
}

function aegis_mfa_factor_state(string $user): string {
    if (!aegis_mfa_enabled()) return 'open';

    $status = aegis_mfa_user_status($user);
    if ($status === 'none') return 'open';

    if (aegis_mfa_ip_trusted(aegis_mfa_client_ip())) return 'open';

    if (aegis_mfa_session_verified()) return 'open';

    return (!aegis_mfa_enforcing() || $status === 'pending') ? 'soft' : 'due';
}

function aegis_mfa_hold_sync(string $user): string {
    if (aegis_mfa_session_verified()) {
        aegis_mfa_hold_release();
        return 'open';
    }
    $state = aegis_mfa_factor_state($user);
    $ip = aegis_mfa_client_ip();
    if ($state === 'open' && aegis_mfa_ip_trusted($ip)) {
        $_SESSION[aegis_mfa_trust_key()] = $ip;
    } else {
        unset($_SESSION[aegis_mfa_trust_key()]);
    }
    if ($state === 'due' && aegis_mfa_hold_ready()) {
        aegis_mfa_hold_apply($user);
    } else {
        aegis_mfa_hold_release();
    }
    return $state;
}

function aegis_mfa_hold_session(): void {
    try {
        $user = aegis_mfa_current_user();
        if ($user !== '') aegis_mfa_hold_sync($user);
    } catch (\Throwable $e) {
        @error_log('aegis-mfa hold: ' . $e->getMessage());
        try { aegis_mfa_hold_release(); } catch (\Throwable $e2) {}
    }
}

function aegis_mfa_request_is_setup(): bool {
    $uri = $_SERVER['REQUEST_URI'] ?? '';
    if (!is_string($uri) || $uri === '') return false;
    return parse_url($uri, PHP_URL_PATH) === '/plugins/aegis.mfa/include/setup.php';
}

function aegis_mfa_request_is_webauthn_endpoint(): bool {
    $uri = $_SERVER['REQUEST_URI'] ?? '';
    if (!is_string($uri) || $uri === '') return false;
    return in_array(parse_url($uri, PHP_URL_PATH), [
        '/plugins/aegis.mfa/include/webauthn.enroll.begin.php',
        '/plugins/aegis.mfa/include/webauthn.enroll.finish.php',
        '/plugins/aegis.mfa/include/webauthn.login.begin.php',
        '/plugins/aegis.mfa/include/webauthn.login.finish.php',
    ], true);
}

function aegis_mfa_verify_submission(string $user, string $code, ?int $now = null): array {
    $now = $now ?? time();
    try {
        $ip = aegis_mfa_client_ip();

        $wait = aegis_mfa_lock_remaining($ip, $now, $user);
        if ($wait > 0) {
            return ['ok' => false, 'locked' => true, 'retry_after' => $wait];
        }

        $code = preg_replace('/\s+/', '', $code);
        $ok = false;
        $method = 'app code';

        if (aegis_mfa_looks_like_backup_code($code)) {
            $method = 'backup code';
            $ok = aegis_mfa_consume_backup_code($user, $code);
        } else {
            $secret = aegis_mfa_get_secret($user);
            if ($secret !== null) {
                $step = aegis_totp_verify_step($secret, $code, 1);
                if ($step !== false) {

                    $ok = aegis_mfa_set_last_step($user, $step);

                }
            }
        }

        if ($ok) {
            aegis_mfa_clear_failures($ip);
            aegis_mfa_mark_verified($user);

            $detail = $method === 'backup code'
                ? 'backup code, ' . aegis_mfa_backup_codes_remaining($user) . ' left'
                : $method;
            @syslog(LOG_INFO, "aegis-mfa: 2FA success for $user from $ip ($detail)");
            return ['ok' => true, 'method' => $method];
        }

        $remaining = aegis_mfa_record_failure($ip, $user, $now, true);
        @syslog(LOG_WARNING, "aegis-mfa: 2FA failure for $user from $ip ($method)");
        if ($remaining <= 0) {
            if (aegis_mfa_lock_remaining('', $now, $user) > 0) {
                @syslog(LOG_WARNING, "aegis-mfa: codes for $user are locked, too many failed codes from all addresses together");
                aegis_mfa_account_lock_alert($user);
            }
            return ['ok' => false, 'locked' => true, 'retry_after' => aegis_mfa_lock_remaining($ip, $now, $user)];
        }
        return ['ok' => false, 'remaining' => $remaining];

    } catch (\Throwable $e) {

        @error_log('aegis-mfa verify: ' . $e->getMessage());
        return ['ok' => false, 'remaining' => 1];
    }
}

function aegis_mfa_verify_passkey_assertion(string $user, array $credentialResponse, ?int $now = null): array {
    $now = $now ?? time();
    try {
        $ip = aegis_mfa_client_ip();

        if (aegis_mfa_is_locked($ip, $now)) {
            return ['ok' => false, 'locked' => true, 'retry_after' => aegis_mfa_lock_remaining($ip, $now)];
        }

        $challenge = aegis_webauthn_take_challenge($user, 'login', 300, $now);
        $credId = $credentialResponse['id'] ?? null;
        $stored = is_string($credId) ? aegis_mfa_webauthn_find_passkey($user, $credId) : null;

        $ok = false;
        if ($challenge !== null && $stored !== null) {
            $r = aegis_webauthn_verify_assertion(
                $credentialResponse, $stored, $challenge,
                aegis_mfa_webauthn_rp_origin(), aegis_mfa_webauthn_rp_id()
            );
            if ($r['ok'] ?? false) {
                $ok = aegis_mfa_webauthn_record_use($user, $credId, (int)$r['sign_count'], $now);
            }
        }

        if ($ok) {
            aegis_mfa_clear_failures($ip);
            aegis_mfa_mark_verified($user);
            @syslog(LOG_INFO, "aegis-mfa: 2FA success for $user from $ip (passkey)");
            return ['ok' => true, 'method' => 'passkey'];
        }

        $remaining = aegis_mfa_record_failure($ip, $user, $now);
        @syslog(LOG_WARNING, "aegis-mfa: 2FA failure for $user from $ip (passkey)");
        if ($remaining <= 0) {
            return ['ok' => false, 'locked' => true, 'retry_after' => aegis_mfa_lock_remaining($ip, $now)];
        }
        return ['ok' => false, 'remaining' => $remaining];

    } catch (\Throwable $e) {

        @error_log('aegis-mfa verify passkey: ' . $e->getMessage());
        return ['ok' => false, 'remaining' => 1];
    }
}

function aegis_mfa_looks_like_backup_code(string $code): bool {
    return (bool)preg_match('/^[0-9a-f]{5}-?[0-9a-f]{5}$/i', $code);
}

function aegis_mfa_backup_code_norm(string $code): string {
    return strtolower((string)preg_replace('/[\s-]+/', '', $code));
}

function aegis_mfa_generate_backup_codes(int $n = 10): array {
    $plain = []; $hashed = [];
    for ($i = 0; $i < $n; $i++) {
        $raw = bin2hex(random_bytes(5));
        $fmt = substr($raw, 0, 5) . '-' . substr($raw, 5);
        $plain[]  = $fmt;
        $hashed[] = password_hash($raw, PASSWORD_DEFAULT);
    }
    return [$plain, $hashed];
}

function aegis_mfa_consume_backup_code(string $user, string $code): bool {
    $norm = aegis_mfa_backup_code_norm($code);
    if (!preg_match('/^[0-9a-f]{10}$/', $norm)) return false;

    $matchedIndex = -1;

    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    $codes = $sec['users'][$user]['backup_codes'] ?? [];
    $used  = $sec['users'][$user]['backup_codes_used'] ?? [];
    if (!is_array($codes)) return false;
    foreach ($codes as $idx => $hash) {
        if (in_array($idx, $used, true)) continue;
        if (is_string($hash) && password_verify($norm, $hash)) { $matchedIndex = $idx; break; }
    }
    if ($matchedIndex < 0) return false;

    $consumed = false;
    aegis_mfa_update_json(aegis_mfa_flash() . '/secrets.json',
        function ($s) use ($user, $matchedIndex, &$consumed) {
            $u = $s['users'][$user] ?? null;
            if (!is_array($u)) return $s;
            $used = $u['backup_codes_used'] ?? [];
            if (in_array($matchedIndex, $used, true)) return $s;
            $used[] = $matchedIndex;
            $s['users'][$user]['backup_codes_used'] = $used;
            $consumed = true;
            return $s;
        });
    return $consumed;
}

function aegis_mfa_backup_codes_remaining(string $user): int {
    $sec = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    $codes = $sec['users'][$user]['backup_codes'] ?? [];
    $used  = $sec['users'][$user]['backup_codes_used'] ?? [];
    if (!is_array($codes)) return 0;
    return max(0, count($codes) - count(is_array($used) ? $used : []));
}
