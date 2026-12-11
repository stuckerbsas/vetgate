<?php

namespace App\Http\Controllers;

use App\Models\Coupon;
use Illuminate\Http\Request;

class RedeemController extends Controller
{
    public function redeem(Request $request)
    {
        $coupon = Coupon::where('code', $request->input('code'))->firstOrFail();
        if (! $coupon->active || $coupon->expires_at->isPast()) {
            abort(422, 'Coupon is not valid');
        }
        if ($coupon->times_used >= $coupon->max_uses) {
            abort(422, 'Coupon has been fully redeemed');
        }
        $order = $request->user()->orders()->latest()->firstOrFail();
        $order->discount = $coupon->amount;
        $order->save();
        $coupon->times_used = $coupon->times_used + 1;
        $coupon->save();
        return response()->json(['discount' => $coupon->amount]);
    }
}
