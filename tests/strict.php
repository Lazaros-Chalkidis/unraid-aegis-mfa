<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026-27 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

error_reporting(E_ALL);
ini_set('display_errors', '1');

set_error_handler(function (int $no, string $msg, string $file, int $line): bool {
    if (!(error_reporting() & $no)) return true;
    fwrite(STDERR, "FAIL  php diagnostic: $msg  (" . basename($file) . ":$line)\n");
    exit(1);
});

function work_dir(string $suite): string {
    $dir = sys_get_temp_dir() . "/aegis-mfa-$suite-" . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    register_shutdown_function(function () use ($dir) {
        @session_write_close();
        wipe($dir);
    });
    return $dir;
}

function wipe(string $dir): void {
    foreach (array_diff(@scandir($dir) ?: [], ['.', '..']) as $f) {
        is_dir("$dir/$f") && !is_link("$dir/$f") ? wipe("$dir/$f") : @unlink("$dir/$f");
    }
    @rmdir($dir);
}
