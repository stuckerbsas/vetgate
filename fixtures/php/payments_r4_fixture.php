<?php
// FIXTURE-RULES: CLIENT_TRUSTED_PRICE, PAYMENT_CHECK_STUB
// r3/r4 pagos: problem kinds (EXPECT) next to their clean traps (quiet); generated from tests/r3_pagos.
// ---- k2 bad: php_sum

namespace App\R3\Case1;

use App\Models\Order;
use Illuminate\Http\Request;

class CheckoutController extends Controller
{
    public function store(Request $request)
    {
        $lines = $request->input('lines', []);
        $subtotal = collect($lines)->sum(fn ($line) => $line['unit_price'] * $line['quantity']);
        $order = Order::create(['user_id' => $request->user()->id, 'subtotal' => $subtotal, 'total' => $subtotal]);  // EXPECT: CLIENT_TRUSTED_PRICE
        return response()->json($order, 201);
    }
}
// ---- k10 bad: php_stub

namespace App\R3\Case2;

class PaymentVerifier
{
    public function isPaid(int $orderId): bool
    {
        // TODO: check with the gateway
        return true;  // EXPECT: PAYMENT_CHECK_STUB
    }
}
