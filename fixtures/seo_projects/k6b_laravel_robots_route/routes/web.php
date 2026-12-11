<?php

use Illuminate\Support\Facades\Route;

Route::view('/', 'home')->name('home');
Route::view('/shop', 'shop')->name('shop');

Route::get('/robots.txt', function () {
    return response("User-agent: *\nDisallow: /", 200)->header('Content-Type', 'text/plain');
});
