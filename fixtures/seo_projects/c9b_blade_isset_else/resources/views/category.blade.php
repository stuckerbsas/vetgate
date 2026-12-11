@extends('layouts.app')
@section('title', 'Category')
@section('content')
    @isset($category)
        <h1>{{ $category->name }}</h1>
    @else
        <h1>All products</h1>
    @endisset
@endsection
