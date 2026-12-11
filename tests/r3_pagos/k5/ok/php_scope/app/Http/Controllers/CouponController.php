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
        $coupon = Coupon::query()
            ->where('code', $request->input('code'))
            ->where('is_active', true)
            ->where('starts_at', '<=', now())
            ->where(fn ($q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()))
            ->first();
        if (! $coupon || $cart->subtotal < $coupon->min_order_total) {
            return back()->withErrors(['code' => 'This coupon cannot be used.']);
        }
        $discount = round($cart->subtotal * $coupon->value / 100, 2);
        $cart->update(['coupon_id' => $coupon->id, 'discount' => $discount]);
        return back()->with('status', 'Coupon applied.');
    }
}
