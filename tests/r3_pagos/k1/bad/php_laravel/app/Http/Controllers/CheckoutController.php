<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class CheckoutController extends Controller
{
    public function store(Request $request)
    {
        $data = $request->validate([
            'product_id' => 'required|exists:products,id',
            'quantity' => 'required|integer|min:1',
            'total' => 'required|numeric|min:0',
        ]);

        $order = Order::create([
            'user_id' => $request->user()->id,
            'product_id' => $data['product_id'],
            'quantity' => $data['quantity'],
            'total' => $data['total'],
            'status' => 'pending',
        ]);

        return redirect()->route('orders.pay', $order);
    }
}
