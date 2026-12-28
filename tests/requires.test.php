<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

require_once __DIR__ . '/strict.php';

$pass = 0; $fail = 0;
function t(string $name, bool $ok): void {
    global $pass, $fail;
    if ($ok) { $pass++; return; }
    $fail++;
    echo "FAIL  $name\n";
}

$srcRoot = __DIR__ . '/../source';

function amfa_read_php_source(string $path): string {
    $code = file_get_contents($path);
    $sep = strpos($code, "\n---\n");
    return $sep !== false ? substr($code, $sep + 5) : $code;
}

function amfa_tokens(string $path): array {
    return token_get_all(amfa_read_php_source($path));
}

function amfa_next_real(array $tokens, int $i): int {
    $n = count($tokens);
    while ($i < $n) {
        if (is_array($tokens[$i]) && in_array($tokens[$i][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
            $i++;
            continue;
        }
        return $i;
    }
    return $i;
}

function amfa_defined_functions(string $path): array {
    $tokens = amfa_tokens($path);
    $out = [];
    foreach ($tokens as $i => $tok) {
        if (!is_array($tok) || $tok[0] !== T_FUNCTION) continue;
        $j = amfa_next_real($tokens, $i + 1);
        if (isset($tokens[$j]) && is_array($tokens[$j]) && $tokens[$j][0] === T_STRING) $out[] = $tokens[$j][1];
    }
    return $out;
}

function amfa_called_aegis_functions(string $path): array {
    $tokens = amfa_tokens($path);
    $out = [];
    foreach ($tokens as $i => $tok) {
        if (!is_array($tok) || $tok[0] !== T_STRING) continue;
        if (strpos($tok[1], 'aegis_') !== 0) continue;
        $j = amfa_next_real($tokens, $i + 1);
        if (isset($tokens[$j]) && $tokens[$j] === '(') $out[] = $tok[1];
    }
    return array_unique($out);
}

function amfa_required_basenames(string $path): array {
    $tokens = amfa_tokens($path);
    $out = [];
    $n = count($tokens);
    foreach ($tokens as $i => $tok) {
        if (!is_array($tok) || $tok[0] !== T_REQUIRE_ONCE) continue;
        $buf = '';
        for ($j = $i + 1; $j < $n && $tokens[$j] !== ';'; $j++) {
            if (is_array($tokens[$j]) && $tokens[$j][0] === T_CONSTANT_ENCAPSED_STRING) {
                $buf .= trim($tokens[$j][1], "'\"");
            }
        }
        if ($buf !== '') $out[] = basename($buf);
    }
    return $out;
}

$allFiles = [];
foreach (glob($srcRoot . '/include/*.php') as $f) {
    $allFiles[basename($f)] = $f;
}
foreach ([$srcRoot . '/challenge.view.php', $srcRoot . '/AegisMfa.page'] as $f) {
    $allFiles[basename($f)] = $f;
}

function amfa_resolve_closure(string $basename, array $allFiles, array &$seen = []): array {
    if (isset($seen[$basename]) || !isset($allFiles[$basename])) return [];
    $seen[$basename] = true;
    $out = [$basename];
    foreach (amfa_required_basenames($allFiles[$basename]) as $req) {
        $out = array_merge($out, amfa_resolve_closure($req, $allFiles, $seen));
    }
    return $out;
}

function amfa_check_file(string $file, array $allFiles): void {
    $base = basename($file);
    $closure = amfa_resolve_closure($base, $allFiles);
    if (!in_array($base, $closure, true)) $closure[] = $base;

    $defined = [];
    foreach (array_unique($closure) as $cb) {
        $defined = array_merge($defined, amfa_defined_functions($allFiles[$cb] ?? $file));
    }
    $defined = array_flip($defined);

    foreach (amfa_called_aegis_functions($file) as $fn) {
        t("$base calls $fn() with something in its require chain defining it", isset($defined[$fn]));
    }
}

foreach ($allFiles as $file) {
    amfa_check_file($file, $allFiles);
}

$page = amfa_read_php_source($srcRoot . '/AegisMfa.page');
preg_match_all('/<div class="amfa-sec( amfa-closed)?" id="(\w+)">\s*<div class="amfa-sec-hd" role="button" tabindex="0" aria-expanded="(\w+)" aria-controls="(\w+)">/',
    $page, $secs, PREG_SET_ORDER);
t('every section of the settings page can be reached and opened with the keyboard', count($secs) === 6 && substr_count($page, '"amfa-sec-hd"') === 6);
foreach ($secs as [, $closed, $id, $expanded, $body]) {
    t("$id says whether it is open, and what it opens", $expanded === ($closed === '' ? 'true' : 'false')
        && substr_count($page, '<div class="amfa-sec-bd" id="' . $body . '">') === 1);
}

t('both dialogs take the theme of the webGUI', preg_match_all('/<div id="amfa(Confirm|Credits)Modal" class="[^"]*\$amfaRootCls/', $page) === 2);
$html = preg_replace('/<\?(php|=).*?\?>/s', '', $page);
t('the settings page closes the divs it opens and no more', substr_count($html, '<div') === substr_count($html, '</div>'));
t('the line between two links at the bottom is a space, gone where the row breaks',
    preg_match_all('~</a><span class="amfa-footer-sep" aria-hidden="true"> </span>\s~', $page) === 3 && substr_count($page, 'amfa-footer-sep') === 3);

$css   = file_get_contents($srcRoot . '/aegis-mfa.css');
$shell = file_get_contents($srcRoot . '/include/AegisMfaShell.php');
$vars = function (string $sel, ?string $from = null) use ($css): array {
    preg_match('/^' . preg_quote($sel) . ' \{(.*?)^\}/ms', $from ?? $css, $m);
    preg_match_all('/--amfa-([\w-]+):\s*([^;]+);/', $m[1], $v);
    return array_combine($v[1], $v[2]);
};
$rgba = function (string $c): array {
    if ($c[0] !== '#') return array_map('floatval', explode(',', substr($c, 5, -1)));
    $hex = strlen($c) === 4 ? preg_replace('/\w/', '$0$0', $c) : $c;
    return [hexdec(substr($hex, 1, 2)), hexdec(substr($hex, 3, 2)), hexdec(substr($hex, 5, 2)), 1];
};
$contrast = function (string $ink, string $paper) use ($rgba): float {
    [$f, $b] = [$rgba($ink), $rgba($paper)];
    $l = [0, 0];
    foreach ([.2126, .7152, .0722] as $i => $weight) {
        foreach ([$f[$i] * $f[3] + $b[$i] * (1 - $f[3]), $b[$i]] as $k => $x) {
            $x /= 255;
            $l[$k] += $weight * ($x <= .03928 ? $x / 12.92 : (($x + .055) / 1.055) ** 2.4);
        }
    }
    return (max($l) + .05) / (min($l) + .05);
};
$dark  = $vars(':root');
$light = array_merge($dark, $vars('.amfa-light'));
foreach (['black' => $dark, 'white' => $light, 'azure' => array_merge($light, $vars('.amfa-theme-azure')),
          'gray' => array_merge($dark, $vars('.amfa-theme-gray'))] as $theme => $v) {
    $pale = [];
    foreach (['c-text', 'c-text-mid', 'c-text-muted', 'c-text-faint', 't-accent', 't-red', 't-green', 't-blue'] as $ink) {
        foreach (['panel-bg', 'sec-hd-bg', 'row-even', 'row-odd', 'ctrl-bg'] as $paper) {
            if ($contrast($v[$ink], $v[$paper]) < 4.5) $pale[] = "$ink on $paper";
        }
    }
    t("$theme: every text colour reads well on every background " . implode(', ', $pale), $pale === []);
}
foreach (['black', 'gray', 'white', 'azure'] as $theme) {
    $v = $vars("body.amfa-th-$theme", $shell);
    $pale = [];
    foreach ([['tx', 'card'], ['sub', 'card'], ['mut', 'card'], ['err', 'card'], ['orange', 'card'],
              ['sub', 'pg'], ['orange', 'pg'], ['in-tx', 'in-bg']] as [$ink, $paper]) {
        if ($contrast($v[$ink], $v[$paper]) < 4.5) $pale[] = "$ink on $paper";
    }
    t("$theme: every text colour of the code prompt reads well " . implode(', ', $pale), $pale === []);
}

echo "\nrequires.test.php: {$pass} passed, {$fail} failed\n";
exit($fail === 0 ? 0 : 1);
