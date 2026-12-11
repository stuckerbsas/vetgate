<?php

namespace App\Http\Controllers;

use App\Models\Post;

class PostController extends Controller
{
    public function show(Post $post)
    {
        return view('blog.show', [
            'post' => $post,
            'canonical' => 'http://barro.test/blog/' . $post->slug,
        ]);
    }
}
