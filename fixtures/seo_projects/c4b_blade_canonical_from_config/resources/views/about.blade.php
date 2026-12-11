@extends('layouts.app')
@section('title', 'About')
@push('head')
    <link rel="canonical" href="{{ config('app.url') }}/about">
@endpush
@section('content')
    <h1>About</h1>
@endsection
