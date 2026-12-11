@extends('layouts.app')
@section('title', $post->title)
@push('head')
    <link rel="canonical" href="{{ $canonical }}">
@endpush
@section('content')
    <article><h1>{{ $post->title }}</h1></article>
@endsection
