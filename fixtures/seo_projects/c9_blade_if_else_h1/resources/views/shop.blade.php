@extends('layouts.app')

@section('title', 'Shop - Barro Studio')

@section('content')
    @if ($category)
        <h1>{{ $category->name }}</h1>
    @else
        <h1>All ceramics</h1>
    @endif
@endsection
