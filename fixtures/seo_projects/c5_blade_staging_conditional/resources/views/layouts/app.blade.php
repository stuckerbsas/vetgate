<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    @if (app()->environment('staging', 'local'))
        <meta name="robots" content="noindex, nofollow">
    @endif
    <title>@yield('title', config('app.name'))</title>
    <meta name="description" content="@yield('description', 'Handmade ceramics from a small studio in Porto.')">
    <link rel="canonical" href="{{ url()->current() }}">
    <meta property="og:title" content="@yield('title', config('app.name'))">
    <meta property="og:description" content="@yield('description', 'Handmade ceramics from a small studio in Porto.')">
    <meta property="og:image" content="{{ asset('img/og-default.jpg') }}">
    <link rel="icon" href="{{ asset('favicon.ico') }}">
    @vite(['resources/css/app.css', 'resources/js/app.js'])
    @stack('head')
</head>
<body class="antialiased">
    @include('partials.nav')
    <main>
        @yield('content')
    </main>
    @include('partials.footer')
</body>
</html>
