<?php
/* ============================================================================
   AEGIS MFA
   Copyright (C) 2026 Lazaros Chalkidis
   License: GPLv3
   ========================================================================= */

error_reporting(E_ALL);
ini_set('display_errors', '1');

set_error_handler(function (int $no, string $msg, string $file, int $line): bool {
    if (!(error_reporting() & $no)) return true;
    fwrite(STDERR, "FAIL  php diagnostic: $msg  (" . basename($file) . ":$line)\n");
    exit(1);
});
