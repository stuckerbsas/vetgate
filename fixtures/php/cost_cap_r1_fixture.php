<?php
// FIXTURE-RULES: PAID_API_UNBOUNDED
// r1 pagos: a run cap (a counter compared with a limit variable) bounds the paid loop.

namespace App\Console\Commands;

use OpenAI\Laravel\Facades\OpenAI;

final class SummarizeReviews
{
    public function handle(): int
    {
        $done = 0;
        $limit = min((int) $this->option('limit'), 200);
        foreach ($this->reviews() as $review) {
            if ($done >= $limit) {
                break;
            }
            $done++;
            $response = OpenAI::chat()->create(['model' => 'gpt-4o-mini', 'messages' => [['role' => 'user', 'content' => $review->body]]]);
            $review->update(['summary' => $response->choices[0]->message->content]);
        }
        return 0;
    }
}
