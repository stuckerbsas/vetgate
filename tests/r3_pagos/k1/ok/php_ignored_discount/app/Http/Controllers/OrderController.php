<?php

namespace App\Http\Controllers;

use App\Models\Order;
use App\Models\Product;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    private const LOYALTY = ['bronze' => 0, 'silver' => 5, 'gold' => 10];

    public function store(Request $request)
    {
        $data = $request->validate([
            'product_id' => 'required|integer',
            'quantity' => 'required|integer|min:1',
            'discount' => 'nullable|numeric',
        ]);
        $product = Product::findOrFail($data['product_id']);
        $subtotal = $product->price_cents * $data['quantity'];
        $percent = self::LOYALTY[$request->user()->loyalty_level] ?? 0;
        $discount = intdiv($subtotal * $percent, 100);
        $order = Order::create([
            'user_id' => $request->user()->id,
            'product_id' => $product->id,
            'quantity' => $data['quantity'],
            'discount_cents' => $discount,
            'total_cents' => $subtotal - $discount,
        ]);
        return response()->json($order, 201);
    }
}
