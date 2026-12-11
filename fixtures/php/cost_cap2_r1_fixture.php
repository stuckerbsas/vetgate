<?php
// FIXTURE-RULES: PAID_API_UNBOUNDED
// r1 pagos: `'limit' => $limit` / `'max_tokens' => $max` are array keys, not a cap on the loop.

namespace App\Console\Commands;

use OpenAI\Laravel\Facades\OpenAI;

final class TagListings
{
    public function handle(int $max, int $limit): int
    {
        foreach ($this->listings(['limit' => $limit]) as $listing) {
            $response = OpenAI::chat()->create(['model' => 'gpt-4o-mini', 'max_tokens' => $max, 'messages' => [['role' => 'user', 'content' => $listing->body]]]); // EXPECT: PAID_API_UNBOUNDED
            $listing->update(['tags' => $response->choices[0]->message->content, 'captioned' => $listing->caption ?? '']);
        }
        return 0;
    }
}
