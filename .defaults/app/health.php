<?php
// Used by start and update to confirm which PHP version Apache is really running.
header('Content-Type: application/json');
header('Cache-Control: no-store');
echo json_encode(['php' => PHP_VERSION, 'sapi' => PHP_SAPI]);
