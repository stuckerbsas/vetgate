<?php

namespace App\Http\Controllers;

use App\Models\Promotion;
use Illuminate\Http\Request;

class CartController extends Controller
{
    public function applyPromotion(Request $request)
    {
        $cart = session('cart');
        $promo = Promotion::where('code', strtoupper($request->promo_code))->firstOrFail();
        $cart['discount'] = min($cart['subtotal'], $promo->amount);
        $cart['total'] = $cart['subtotal'] - $cart['discount'];
        session(['cart' => $cart]);
        return redirect()->route('cart.show');
    }
}
