@extends('layouts.app')

@section('title', 'Barro Studio')

@push('head')
    <meta property="og:title" content="Barro Studio">
    <meta property="og:image" content="{{ asset('img/og-home.jpg') }}">
@endpush

@section('content')
    <h1>Handmade ceramics</h1>
    <p>Small-batch stoneware, thrown and glazed by hand.</p>
@endsection
