<?php

use Illuminate\Support\Facades\Route;

Route::view('/', 'welcome');
Route::middleware(['auth', 'verified'])->group(function () {
    Route::get('/reports', fn () => view('reports.index'));
});
