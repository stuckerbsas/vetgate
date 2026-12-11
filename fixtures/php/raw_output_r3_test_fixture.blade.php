{{-- FIXTURE-RULES: XSS_RAW_HTML --}}
<p>{!! $comment->body !!}</p> {{-- EXPECT: XSS_RAW_HTML --}}
<p>{!! nl2br($review->body) !!}</p> {{-- EXPECT: XSS_RAW_HTML --}}
<p>{!! clean($comment->body) !!}</p> {{-- SAFE: sanitized right here --}}
<p>{!! Purifier::clean($post->content) !!}</p> {{-- SAFE: sanitized right here --}}
<p>{!! nl2br(e($review->body)) !!}</p> {{-- SAFE: escaped first --}}
<div>{!! $post->body_html !!}</div> {{-- SAFE: rendered html field --}}
