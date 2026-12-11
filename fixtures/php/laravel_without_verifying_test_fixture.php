<?php
// FIXTURE-RULES: CERT_VALIDATION_DISABLED

use Illuminate\Support\Facades\Http;

class PaymentGateway
{
    public function charge(int $cents): array
    {
        return Http::withoutVerifying()->post('https://pay.example/v1/charges', ['amount' => $cents])->json(); // EXPECT: CERT_VALIDATION_DISABLED
    }

    public function status(string $id): array
    {
        return Http::withToken(config('pay.key'))->get("https://pay.example/v1/charges/{$id}")->json(); // SAFE
    }
}
