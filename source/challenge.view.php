<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once '/usr/local/emhttp/plugins/aegis.mfa/include/AegisMfaEnroll.php';

if (!aegis_mfa_request_wants_page()) {
    http_response_code(401);
    exit;
}

$amfaUser  = aegis_mfa_current_user();
$amfaHere  = '/login' . (isset($_GET['aegis_mfa_backup']) ? '?aegis_mfa_backup=1' : '');

$amfaStart = isset($start_page) && is_string($start_page) ? $start_page : 'Dashboard';
$amfaStart = preg_replace('#^[/\\\\]+#', '', $amfaStart);

$amfaStatus = aegis_mfa_user_status($amfaUser);
$amfaDry    = !aegis_mfa_enforcing();

$amfaGrace = 0;
if ($amfaStatus === 'pending') {
    $amfaSec   = aegis_mfa_read_json(aegis_mfa_flash() . '/secrets.json');
    $amfaGrace = (int)($amfaSec['users'][$amfaUser]['grace_until'] ?? 0);
}

if (isset($_GET['aegis_mfa_skip']) && ($amfaDry || $amfaStatus === 'pending')) {
    aegis_mfa_mark_nudged($amfaUser);
    header('Location: /' . $amfaStart);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['aegis_mfa_code'])) {
    if (!aegis_mfa_csrf_check($_POST['aegis_mfa_csrf'] ?? '')) {
        $_SESSION['aegis_mfa_error'] = aegis_mfa_t('Session expired, please try again.');
    } else {
        $res = aegis_mfa_verify_submission($amfaUser, (string)$_POST['aegis_mfa_code']);
        if (($res['ok'] ?? false) === true) {
            header('Location: /' . $amfaStart);
            exit;
        }
        if (($res['locked'] ?? false) !== true) {
            $amfaLeft = (int)($res['remaining'] ?? 0);
            $_SESSION['aegis_mfa_error'] = aegis_mfa_t($amfaLeft === 1
                ? 'Invalid code, {count} attempt remaining.' : 'Invalid code, {count} attempts remaining.', ['count' => $amfaLeft]);
        }
    }
    header('Location: ' . $amfaHere);
    exit;
}

$amfaError = $_SESSION['aegis_mfa_error'] ?? '';
unset($_SESSION['aegis_mfa_error']);

$amfaLockSeconds = aegis_mfa_lock_remaining(aegis_mfa_client_ip(), null, $amfaUser);
if ($amfaLockSeconds > 0) {
    $amfaError = aegis_mfa_t('Too many attempts. Try again in {minutes} min.', ['minutes' => max(1, (int)ceil($amfaLockSeconds / 60))]);
    header('Refresh: ' . ($amfaLockSeconds + 1) . '; url=' . $amfaHere);
}

$amfaCsrf   = aegis_mfa_csrf_token();
$amfaUnraidCsrf = (string)(aegis_mfa_var_ini()['csrf_token'] ?? '');
$amfaTime   = date('H:i:s T');
$amfaEsc    = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');

$amfaHasPasskey = $amfaStatus === 'enrolled' && aegis_mfa_webauthn_passkeys($amfaUser);
$amfaPasskeysOffered = $amfaHasPasskey && aegis_mfa_webauthn_available();
$amfaPasskeyOnly = $amfaHasPasskey && aegis_mfa_get_secret($amfaUser) === null;
$amfaBackup = $amfaPasskeyOnly || isset($_GET['aegis_mfa_backup']);

require_once '/usr/local/emhttp/plugins/aegis.mfa/include/AegisMfaShell.php';

aegis_mfa_shell_open(aegis_mfa_t('Two-factor authentication'));

if ($amfaStatus === 'pending' || $amfaStatus === 'locked') {
?>
        <div class="amfa-cols">
            <div class="amfa-main">
                <p class="amfa-lead"><?= aegis_mfa_e('Set up two-factor authentication') ?></p>
                <p class="amfa-sub">
                    <?php if ($amfaStatus === 'locked'): ?>
                    <?= aegis_mfa_e('Your enrolment grace period has expired. You must set up 2FA now to continue.') ?>
                    <?php else: ?>
                    <?= aegis_mfa_e('Your administrator requires two-factor authentication for this account.') ?>
                    <?php if ($amfaGrace > 0): ?>
                    <?= aegis_mfa_e('You can put this off until {date}.', ['date' => date('Y-m-d H:i', $amfaGrace)]) ?>
                    <?php endif; ?>
                    <?php endif; ?>
                </p>
                <form method="get" action="/plugins/aegis.mfa/include/setup.php">
                    <button type="submit" class="amfa-btn"><?= aegis_mfa_e('Begin setup') ?></button>
                </form>
                <?php if ($amfaStatus === 'pending' || $amfaDry): ?>
                <p class="amfa-skip"><a href="/login?aegis_mfa_skip=1"><?=
                    aegis_mfa_e($amfaStatus === 'pending' ? 'Not now, continue to the dashboard' : 'Continue anyway (dry-run)')
                ?></a></p>
                <?php endif; ?>
            </div>
            <div class="amfa-shieldbox"><?= aegis_mfa_shell_shield() ?></div>
        </div>
<?php
} else {
?>
        <div class="amfa-cols">
            <div class="amfa-main">
                <?php if (!$amfaBackup): ?>
                <p class="amfa-sub"><?= aegis_mfa_e('Enter the 6-digit code from your authenticator app') ?></p>
                <?php elseif ($amfaPasskeyOnly && $amfaPasskeysOffered): ?>
                <p class="amfa-sub"><?= aegis_mfa_e('Use your passkey below, or enter one of your backup codes') ?></p>
                <?php else: ?>
                <p class="amfa-sub"><?= aegis_mfa_e('Enter one of your backup codes') ?></p>
                <?php endif; ?>
                <form method="post" autocomplete="off">
                    <input type="hidden" name="aegis_mfa_csrf" value="<?= $amfaEsc($amfaCsrf) ?>">
                    <?php if (!$amfaBackup): ?>
                    <input class="amfa-code" type="text" name="aegis_mfa_code" inputmode="numeric"
                           autocomplete="one-time-code" maxlength="16" placeholder="000000"
                           autofocus <?= $amfaLockSeconds > 0 ? 'disabled' : '' ?>>
                    <?php else: ?>
                    <input class="amfa-code" style="letter-spacing: .1em; font-size: 1.5rem;" type="text"
                           name="aegis_mfa_code" autocomplete="off" maxlength="16" placeholder="xxxxx-xxxxx"
                           autofocus <?= $amfaLockSeconds > 0 ? 'disabled' : '' ?>>
                    <?php endif; ?>
                    <button type="submit" class="amfa-btn" <?= $amfaLockSeconds > 0 ? 'disabled' : '' ?>><?= aegis_mfa_e('Verify') ?></button>
                </form>
                <?php if ($amfaPasskeysOffered): ?>
                <p class="amfa-skip" style="margin-top: 1rem;">
                    <a href="#" id="amfaPkBtn"><?= aegis_mfa_e('Use a passkey instead') ?></a>
                </p>
                <p class="amfa-error" id="amfaPkErr" style="display:none;"></p>
                <?php endif; ?>
                <?php if ($amfaError !== ''): ?>
                <p class="amfa-error">
                    <?= $amfaEsc($amfaError) ?>
                    <span class="amfa-clock"><?= aegis_mfa_e('Server time: {time}', ['time' => $amfaTime]) ?></span>
                </p>
                <?php endif; ?>
                <?php if ($amfaDry): ?>
                <p class="amfa-skip"><a href="/login?aegis_mfa_skip=1"><?= aegis_mfa_e('Continue without a code (dry-run)') ?></a></p>
                <?php endif; ?>
            </div>
            <div class="amfa-shieldbox"><?= aegis_mfa_shell_shield() ?></div>
        </div>
        <?php if (!$amfaBackup): ?>
        <p class="amfa-hint"><?= aegis_mfa_h('You can also enter {link}one of your backup codes{end} {format}.', [
            'link' => '<a href="/login?aegis_mfa_backup=1">', 'end' => '</a>', 'format' => '<span class="amfa-nowrap">(xxxxx-xxxxx)</span>',
        ]) ?></p>
        <?php elseif (!$amfaPasskeyOnly): ?>
        <p class="amfa-hint"><?= aegis_mfa_h('Or go back to {link}the 6-digit code from your app{end}.', ['link' => '<a href="/login">', 'end' => '</a>']) ?></p>
        <?php elseif (!$amfaPasskeysOffered): ?>
        <p class="amfa-hint"><?= aegis_mfa_e('Your passkey works only at the address it was set up for.') ?></p>
        <?php endif; ?>
        <?php if (aegis_mfa_bypass_hash($amfaUser) !== ''): ?>
        <p class="amfa-hint"><?= aegis_mfa_e('A setup link is waiting for this account. Open it now: it only works after the password.') ?></p>
        <?php endif; ?>
<?php if ($amfaPasskeysOffered): ?>
<script>
<?= aegis_mfa_webauthn_js() ?>
(function () {
    var btn = document.getElementById('amfaPkBtn');
    var err = document.getElementById('amfaPkErr');
    var failed = <?= aegis_mfa_js(aegis_mfa_t($amfaPasskeyOnly
        ? 'Passkey sign-in did not complete ({reason}). Try again, or use a backup code.'
        : 'Passkey sign-in did not complete ({reason}). Try again, or use your code.')) ?>;
    if (!btn) return;
    if (!amfaWebauthnSupported()) { btn.parentNode.style.display = 'none'; return; }
    var busy = false;
    btn.addEventListener('click', function (e) {
        e.preventDefault();
        if (busy) return;
        busy = true;
        err.style.display = 'none';
        btn.textContent = <?= aegis_mfa_js(aegis_mfa_t('Waiting for your passkey...')) ?>;
        amfaWebauthnLogin(<?= aegis_mfa_js($amfaCsrf) ?>, <?= aegis_mfa_js($amfaUnraidCsrf) ?>, function (fin) {
            window.location.href = fin.redirect || '/';
        }, function (reason) {
            busy = false;
            btn.textContent = <?= aegis_mfa_js(aegis_mfa_t('Use a passkey instead')) ?>;
            err.textContent = failed.split('{reason}').join(reason);
            err.style.display = 'block';
        });
    });
})();
</script>
<?php endif; ?>
<?php
}

aegis_mfa_mark_seen($amfaUser);

$amfaFoot = '<a href="/logout">' . aegis_mfa_e('Sign out') . '</a>'
    . '<span class="amfa-lockout" tabindex="0">' . aegis_mfa_e('Locked Out?')
    . '<span class="amfa-lockout-tip" role="tooltip">' . aegis_mfa_shell_ways_back('<br>') . '</span></span>';

aegis_mfa_shell_close($amfaFoot);
