<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

class AddSiteHeaders
{
    public function handle(Request $request, Closure $next)
    {
        $response = $next($request);
        $response->headers->set('X-Robots-Tag', 'noindex');
        return $response;
    }
}
