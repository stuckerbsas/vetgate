@extends('layouts.app')

@section('title', $post->title)

@push('head')
    <meta property="og:type" content="article">
    <meta property="og:title" content="{{ $post->title }}">
    <meta property="og:description" content="{{ $post->excerpt }}">
    <meta property="og:image" content="{{ $post->cover_url }}">
@endpush

@section('content')
    <article><h1>{{ $post->title }}</h1>{!! $post->body_html !!}</article>
@endsection
