<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{ $title ?? 'Barro Studio' }}</title>
    <meta name="description" content="{{ $description ?? 'Handmade ceramics from Porto.' }}">
    <link rel="canonical" href="{{ url()->current() }}">
    <meta property="og:title" content="{{ $title ?? 'Barro Studio' }}">
    <meta property="og:description" content="{{ $description ?? 'Handmade ceramics from Porto.' }}">
    <meta property="og:image" content="{{ asset('img/og.jpg') }}">
    {{ $head ?? '' }}
</head>
<body>
    {{ $slot }}
</body>
</html>
