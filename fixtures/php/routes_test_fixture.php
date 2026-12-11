<?php
// FIXTURE-RULES: ENDPOINT_NO_AUTH, SECURITY_BYPASS_TODO, TEST_STUB_LEAK

Route::get('/items', [ItemController::class, 'index']); // SAFE: read-only
Route::post('/items', [ItemController::class, 'store']); // EXPECT: ENDPOINT_NO_AUTH
Route::delete('/items/{id}', function ($id) { Item::destroy($id); }); // EXPECT: ENDPOINT_NO_AUTH
$app->put('/profile', 'ProfileHandler'); // EXPECT: ENDPOINT_NO_AUTH
Route::post('/register', [RegisterController::class, 'store']); // SAFE: anonymous by necessity
Route::post('/password/forgot', [PasswordController::class, 'email']); // SAFE: anonymous by necessity

class ItemController
{
    #[Route('/items/import', methods: ['POST'])] // EXPECT: ENDPOINT_NO_AUTH
    public function import() {}

    #[Route('/items/list', methods: ['GET'])] // SAFE: read-only
    public function list() {}
}

// TODO: skip signature validation until the partner fixes their keys  EXPECT: SECURITY_BYPASS_TODO
// TODO: add pagination  (SAFE: unrelated topic)
# FIXME disable csrf for the webhook  EXPECT: SECURITY_BYPASS_TODO

