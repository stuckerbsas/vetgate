<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class CheckoutController extends Controller
{
    public function store(Request $request)
    {
        $lines = $request->input('lines', []);
        $subtotal = collect($lines)->sum(fn ($line) => $line['unit_price'] * $line['quantity']);
        $order = Order::create(['user_id' => $request->user()->id, 'subtotal' => $subtotal, 'total' => $subtotal]);
        return response()->json($order, 201);
    }
}
