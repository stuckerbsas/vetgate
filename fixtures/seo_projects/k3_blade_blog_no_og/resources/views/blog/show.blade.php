@extends('layouts.app')

@section('title', $post->title)
@section('description', $post->excerpt)

@section('content')
    <article>
        <h1>{{ $post->title }}</h1>
        <img src="{{ $post->cover_url }}" alt="{{ $post->title }}" width="1200" height="630">
        {!! $post->body_html !!}
    </article>
@endsection
