<?php
// FIXTURE-RULES: DEBUG_ERROR_DETAILS_ENABLED, EMPTY_CATCH_BLOCK

ini_set('display_errors', '1'); // EXPECT: DEBUG_ERROR_DETAILS_ENABLED
ini_set('display_errors', '0'); // SAFE: off

if (getenv('APP_ENV') === 'local') {
    ini_set('display_errors', 'On'); // SAFE: development only
}

function store($repo, $row)
{
    try {
        $repo->insert($row);
    } catch (\Throwable $e) { return; } // EXPECT: EMPTY_CATCH_BLOCK
}

function storeLogged($repo, $row)
{
    try {
        $repo->insert($row);
    } catch (\Throwable $e) {
        error_log($e->getMessage()); // SAFE: logged
        return;
    }
}
