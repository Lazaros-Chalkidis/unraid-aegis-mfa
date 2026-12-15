<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once '/usr/local/emhttp/plugins/aegis.mfa/include/AegisMfaEnroll.php';

if (!aegis_mfa_request_wants_page()) {
    http_response_code(401);
    exit;
}

$amfaUser  = aegis_mfa_current_user();
$amfaError = '';
$amfaLockSeconds = 0;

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
        $amfaError = 'Session expired, please try again.';
    } else {
        $res = aegis_mfa_verify_submission($amfaUser, (string)$_POST['aegis_mfa_code']);
        if (($res['ok'] ?? false) === true) {
            header('Location: /' . $amfaStart);
            exit;
        }
        if (($res['locked'] ?? false) === true) {
            $amfaLockSeconds = (int)($res['retry_after'] ?? 0);
        } else {
            $amfaError = 'Invalid code, ' . (int)($res['remaining'] ?? 0) . ' attempts remaining.';
        }
    }
}

if ($amfaLockSeconds <= 0) $amfaLockSeconds = aegis_mfa_lock_remaining(aegis_mfa_client_ip(), null, $amfaUser);
if ($amfaLockSeconds > 0) {
    $amfaError = 'Too many attempts. Try again in ' . max(1, (int)ceil($amfaLockSeconds / 60)) . ' min.';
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

aegis_mfa_shell_open('Two-factor authentication');

if ($amfaStatus === 'pending' || $amfaStatus === 'locked') {
?>
        <div class="amfa-cols">
            <div class="amfa-main">
                <p class="amfa-lead">Set up two-factor authentication</p>
                <p class="amfa-sub">
                    <?php if ($amfaStatus === 'locked'): ?>
                    Your enrolment grace period has expired. You must set up 2FA now to continue.
                    <?php else: ?>
                    Your administrator requires two-factor authentication for this account.
                    <?php if ($amfaGrace > 0): ?>
                    You can put this off until <?= $amfaEsc(date('Y-m-d', $amfaGrace)) ?>.
                    <?php endif; ?>
                    <?php endif; ?>
                </p>
                <form method="get" action="/plugins/aegis.mfa/include/setup.php">
                    <button type="submit" class="amfa-btn">Begin setup</button>
                </form>
                <?php if ($amfaStatus === 'pending' || $amfaDry): ?>
                <p class="amfa-skip"><a href="/login?aegis_mfa_skip=1"><?=
                    $amfaStatus === 'pending' ? 'Not now, continue to the dashboard' : 'Continue anyway (dry-run)'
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
                <p class="amfa-sub">Enter the 6-digit code from your authenticator app</p>
                <?php elseif ($amfaPasskeyOnly && $amfaPasskeysOffered): ?>
                <p class="amfa-sub">Use your passkey below, or enter one of your backup codes</p>
                <?php else: ?>
                <p class="amfa-sub">Enter one of your backup codes</p>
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
                    <button type="submit" class="amfa-btn" <?= $amfaLockSeconds > 0 ? 'disabled' : '' ?>>Verify</button>
                </form>
                <?php if ($amfaPasskeysOffered): ?>
                <p class="amfa-skip" style="margin-top: 1rem;">
                    <a href="#" id="amfaPkBtn">Use a passkey instead</a>
                </p>
                <p class="amfa-error" id="amfaPkErr" style="display:none;"></p>
                <?php endif; ?>
                <?php if ($amfaError !== ''): ?>
                <p class="amfa-error">
                    <?= $amfaEsc($amfaError) ?>
                    <span class="amfa-clock">Server time: <?= $amfaEsc($amfaTime) ?></span>
                </p>
                <?php endif; ?>
                <?php if ($amfaDry): ?>
                <p class="amfa-skip"><a href="/login?aegis_mfa_skip=1">Continue without a code (dry-run)</a></p>
                <?php endif; ?>
            </div>
            <div class="amfa-shieldbox"><?= aegis_mfa_shell_shield() ?></div>
        </div>
        <?php if (!$amfaBackup): ?>
        <p class="amfa-hint">You can also enter <a href="/login?aegis_mfa_backup=1">one of your backup codes</a> <span class="amfa-nowrap">(xxxxx-xxxxx).</span></p>
        <?php elseif (!$amfaPasskeyOnly): ?>
        <p class="amfa-hint">Or go back to <a href="/login">the 6-digit code from your app</a>.</p>
        <?php elseif (!$amfaPasskeysOffered): ?>
        <p class="amfa-hint">Your passkey works only at the address it was set up for.</p>
        <?php endif; ?>
        <?php if (aegis_mfa_bypass_hash($amfaUser) !== ''): ?>
        <p class="amfa-hint">A setup link is waiting for this account. Open it now: it only works after the password.</p>
        <?php endif; ?>
<?php if ($amfaPasskeysOffered): ?>
<script>
<?= aegis_mfa_webauthn_js() ?>
(function () {
    var btn = document.getElementById('amfaPkBtn');
    var err = document.getElementById('amfaPkErr');
    var other = <?= aegis_mfa_js($amfaPasskeyOnly ? 'a backup code' : 'your code') ?>;
    if (!btn) return;
    if (!amfaWebauthnSupported()) { btn.parentNode.style.display = 'none'; return; }
    btn.addEventListener('click', function (e) {
        e.preventDefault();
        err.style.display = 'none';
        btn.textContent = 'Waiting for your passkey...';
        amfaWebauthnLogin(<?= aegis_mfa_js($amfaCsrf) ?>, <?= aegis_mfa_js($amfaUnraidCsrf) ?>, function (fin) {
            window.location.href = fin.redirect || '/';
        }, function (reason) {
            btn.textContent = 'Use a passkey instead';
            err.textContent = 'Passkey sign-in did not complete (' + reason + '). Try again, or use ' + other + '.';
            err.style.display = 'block';
        });
    });
})();
</script>
<?php endif; ?>
<?php
}

aegis_mfa_mark_seen($amfaUser);

$amfaLockedTip = 'Option 1: From a terminal on your PC run <code>ssh root@ip</code> or hostname '
    . '(e.g. <code>ssh root@tower</code> or <code>ssh root@10.0.0.5</code>), give your root password, '
    . 'then run <code>aegis-mfa disable</code>. A keyboard and monitor on the server does the same. '
    . 'If <code>aegis-mfa</code> is missing or errors out, run<br>'
    . '<code>bash /boot/config/plugins/aegis.mfa/recover.sh</code><br>'
    . 'Option 2: With physical access, shut the server down, take the USB boot drive out and put it '
    . 'in any computer. In <code>config/plugins/aegis.mfa/</code> on the stick create an empty file '
    . 'named <code>DISABLE.flag</code>, put it back and boot. This does not work with an internal '
    . 'boot device, so there use Option 1.';

aegis_mfa_shell_close('<a href="/logout">Sign out</a>'
    . '<span class="amfa-lockout" tabindex="0">Locked Out?'
    . '<span class="amfa-lockout-tip" role="tooltip">' . $amfaLockedTip . '</span></span>');
