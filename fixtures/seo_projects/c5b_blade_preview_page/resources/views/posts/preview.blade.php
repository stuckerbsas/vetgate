@extends('layouts.app')
@section('title', 'Preview: ' . $post->title)
@push('head')
    <meta name="robots" content="noindex, nofollow">
@endpush
@section('content')
    <article><h1>{{ $post->title }}</h1></article>
@endsection
