<?php

namespace App\Http\Controllers;

use App\Models\Coupon;
use Illuminate\Http\Request;

class CouponController extends Controller
{
    public function apply(Request $request)
    {
        $request->validate(['code' => 'required|string']);
        $cart = $request->user()->cart;
        $coupon = Coupon::where('code', $request->input('code'))->first();
        if (! $coupon) {
            return back()->withErrors(['code' => 'Invalid coupon code.']);
        }
        $discount = $coupon->type === 'fixed'
            ? $coupon->value
            : round($cart->subtotal * $coupon->value / 100, 2);
        $cart->update(['coupon_id' => $coupon->id, 'discount' => $discount]);
        return back()->with('status', 'Coupon applied.');
    }
}
