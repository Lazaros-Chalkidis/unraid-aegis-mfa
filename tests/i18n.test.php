<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/strict.php';

$work = work_dir('i18n');
define('AEGIS_MFA_FLASH_DIR', $work . '/flash');
define('AEGIS_MFA_STATE_DIR', $work . '/state');
define('AEGIS_MFA_DYNAMIX_CFG', $work . '/dynamix.cfg');
define('AEGIS_MFA_DYNAMIX_DEFAULT', $work . '/default.cfg');
define('AEGIS_MFA_LANGUAGES', $work . '/languages');
mkdir(AEGIS_MFA_LANGUAGES);

require __DIR__ . '/../source/include/AegisMfaHelpers.php';

$pass = 0; $fail = 0;
function t(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; return; }
    $fail++;
    echo "FAIL  $name\n";
}

function amfa_text_calls(string $path): array {
    $code = file_get_contents($path);
    $sep  = strpos($code, "\n---\n");
    $tok  = [];
    foreach (token_get_all($sep !== false ? substr($code, $sep + 5) : $code) as $k) {
        if (!is_array($k)) $k = [0, $k];
        if (!in_array($k[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) $tok[] = $k;
    }
    $calls = [];
    foreach ($tok as $i => [$type, $name]) {
        if ($type !== T_STRING || !in_array($name, ['aegis_mfa_t', 'aegis_mfa_e', 'aegis_mfa_h'], true)) continue;
        if ($tok[$i - 1][0] === T_FUNCTION || $tok[$i + 1][1] !== '(') continue;
        $keys = [];
        for ($j = $i + 1, $depth = 0; isset($tok[$j]); $j++) {
            $s = $tok[$j][1];
            if ($s === '(' || $s === '[') $depth++;
            if ($s === ')' || $s === ']') $depth--;
            if ($depth === 0 || ($s === ',' && $depth === 1)) break;
            if ($tok[$j][0] === T_CONSTANT_ENCAPSED_STRING && in_array($tok[$j - 1][1], ['(', '?', ':'], true)
                && in_array($tok[$j + 1][1], [')', ',', ':'], true)) {
                $keys[] = strtr(substr($s, 1, -1), ["\\'" => "'", '\\\\' => '\\']);
            }
        }
        $calls[] = $keys;
    }
    return $calls;
}

function amfa_placeholders(string $s): array {
    preg_match_all('/\{\w+\}/', $s, $m);
    $names = array_unique($m[0]);
    sort($names);
    return $names;
}

function amfa_language(string $locale, ?string $file = null): void {
    file_put_contents(AEGIS_MFA_DYNAMIX_CFG, "[display]\nlocale=\"$locale\"\n");
    if ($file !== null) file_put_contents(AEGIS_MFA_LANGUAGES . "/$locale.js", $file);
    aegis_mfa_messages(true);
}

$src  = __DIR__ . '/../source';
$used = ['Off', 'Dry-run', 'Not protecting', 'Protecting'];
$open = 0;
foreach (array_merge(["$src/AegisMfa.page", "$src/challenge.view.php"], glob("$src/include/*.php")) as $f) {
    foreach (amfa_text_calls($f) as $keys) {
        $used = array_merge($used, $keys);
        if (!$keys) $open++;
    }
}
$used = array_values(array_unique($used));
t('the texts of the code are found', count($used) > 250);
t('only the status word and the two helpers pass a text on in a variable', $open === 3);

$files = glob("$src/languages/*.js");
t('the eleven languages are there',
    array_diff(['de_DE', 'el_GR', 'es_ES', 'fr_FR', 'it_IT', 'pt_BR', 'pt_PT', 'ru_RU', 'sv_SE', 'zh_CN', 'zh_TW'],
        array_map(fn($f) => basename($f, '.js'), $files)) === []);

foreach ($files as $f) {
    $lang = basename($f, '.js');
    $raw  = str_replace("\r\n", "\n", file_get_contents($f));
    t("$lang is a name that Unraid gives to a language", preg_match('/^[a-z]{2,3}_[A-Z]{2}$/D', $lang) === 1);
    $form = preg_match('/^window\.amfaI18nMessages = (\{\n.*\n\});\n$/Ds', $raw, $m) === 1;
    $msg  = $form ? json_decode($m[1], true) : null;
    t("$lang has the form of a language file", is_array($msg));
    if (!is_array($msg)) continue;

    $keys   = array_map('strval', array_keys($msg));
    $sorted = $keys;
    usort($sorted, fn($a, $b) => strcmp(strtolower($a), strtolower($b)) ?: strcmp($a, $b));
    t("$lang has one text per line, in order, each once", $keys === $sorted && substr_count($raw, "\n") === count($keys) + 2);
    $gone = array_diff($used, $keys);
    t("$lang has every text of the code: " . implode(' | ', $gone), $gone === []);
    $dead = array_diff($keys, $used);
    t("$lang has no text that the code lost: " . implode(' | ', $dead), $dead === []);

    $bad = [];
    foreach ($msg as $k => $v) {
        if (!is_string($v) || $v === '' || trim($v) !== $v || preg_match('/[<\x00-\x1f]|&#?\w+;|\x{2014}/u', $v) !== 0
            || amfa_placeholders((string)$k) !== amfa_placeholders($v)) $bad[] = $k;
    }
    t("$lang keeps the placeholders and has no markup: " . implode(' | ', $bad), $bad === []);
}

t('without a setting the locale is empty', aegis_mfa_locale() === '');
t('without a locale the texts are English', aegis_mfa_messages(true) === [] && aegis_mfa_t('Verify') === 'Verify' && aegis_mfa_lang() === 'en');
amfa_language('el_GR');
t('the locale comes from the display settings of Unraid', aegis_mfa_locale() === 'el_GR');
t('a language without a file is English', aegis_mfa_messages() === [] && aegis_mfa_t('Verify') === 'Verify' && aegis_mfa_lang() === 'en');

amfa_language('el_GR', 'window.amfaI18nMessages = ' . json_encode([
    'Verify' => 'Έλεγχος', 'Cancel' => '', 'Save' => 5, 'Off' => ['x'],
    'Hello {name}' => '<b>{name}</b> & "{name}"', '{a} and {b}' => '{b} και {a}',
]) . ";\n");
t('a text of the file is used', aegis_mfa_t('Verify') === 'Έλεγχος');
t('the page says which language and country', aegis_mfa_lang() === 'el-GR');
t('an empty text or one of another type is English',
    aegis_mfa_t('Cancel') === 'Cancel' && aegis_mfa_t('Save') === 'Save' && aegis_mfa_t('Off') === 'Off');
t('a text that the file does not have is English', aegis_mfa_t('{n} left', ['n' => 3]) === '3 left');
t('the values follow their names', aegis_mfa_t('{a} and {b}', ['a' => 1, 'b' => 2]) === '2 και 1');
t('a value that looks like a name stays as it is', aegis_mfa_t('{a} and {b}', ['a' => '{b}', 'b' => 'x']) === 'x και {b}');
t('the text and the value are escaped',
    aegis_mfa_e('Hello {name}', ['name' => "<i>'"]) === '&lt;b&gt;&lt;i&gt;&#039;&lt;/b&gt; &amp; &quot;&lt;i&gt;&#039;&quot;');
t('only the markup of the code stays markup',
    aegis_mfa_h('Hello {name}', ['name' => '<code>x</code>']) === '&lt;b&gt;<code>x</code>&lt;/b&gt; &amp; &quot;<code>x</code>&quot;');

require __DIR__ . '/../source/include/AegisMfaShell.php';
$ways = aegis_mfa_shell_ways_back('<br>');
t('the recovery command is whole and goes to a new line only after a slash',
    strpos(strip_tags($ways), 'bash /boot/config/plugins/aegis.mfa/recover.sh') !== false
    && strpos($ways, '/<wbr>recover.sh') !== false && preg_match('~[^/]<wbr>~', $ways) === 0);

foreach (['' => 'an empty', '{"Verify": "x"' => 'a cut', 'Verify: x' => 'a foreign', '{"Verify": "' . "\xe1" . '"}' => 'a file that is not UTF-8,', '[1, 2]' => 'a list in the'] as $raw => $what) {
    amfa_language('it_IT', $raw);
    t("$what language file is English", aegis_mfa_messages() === [] && aegis_mfa_t('Verify') === 'Verify');
}
mkdir(AEGIS_MFA_LANGUAGES . '/es_ES.js');
amfa_language('es_ES');
t('a directory in place of the file is English', aegis_mfa_messages() === []);

file_put_contents($work . '/secret.js', '{"Verify": "read"}');
foreach (['../secret', 'el_GR/../../secret', 'el_GR.js', 'EL_gr', 'el', 'el_GRE', '/el_GR', 'el_GR x'] as $bad) {
    amfa_language($bad);
    t("\"$bad\" is not a locale", aegis_mfa_locale() === '' && aegis_mfa_messages() === []);
}

amfa_language('el_GR');
foreach ([["el_GR\n", 'el_GR'], [['x'], 'el_GR'], [7, 'el_GR'], ['', ''], ['de_DE', 'de_DE']] as [$given, $want]) {
    $GLOBALS['display'] = ['locale' => $given];
    t('the page passes on ' . json_encode($given), aegis_mfa_locale() === $want);
}
unset($GLOBALS['display']);

echo "\ni18n.test.php: {$pass} passed, {$fail} failed\n";
exit($fail === 0 ? 0 : 1);
