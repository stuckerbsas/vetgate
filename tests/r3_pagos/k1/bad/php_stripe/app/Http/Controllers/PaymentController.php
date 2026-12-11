<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Stripe\StripeClient;

class PaymentController extends Controller
{
    public function __construct(private StripeClient $stripe) {}

    public function intent(Request $request)
    {
        $intent = $this->stripe->paymentIntents->create([
            'amount' => (int) round($request->input('amount') * 100),
            'currency' => 'eur',
            'customer' => $request->user()->stripe_id,
        ]);

        return response()->json(['client_secret' => $intent->client_secret]);
    }
}
