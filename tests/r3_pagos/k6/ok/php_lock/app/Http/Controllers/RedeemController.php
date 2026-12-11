<?php

namespace App\Http\Controllers;

use App\Models\Coupon;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class RedeemController extends Controller
{
    public function redeem(Request $request)
    {
        $discount = DB::transaction(function () use ($request) {
            $coupon = Coupon::where('code', $request->input('code'))->lockForUpdate()->firstOrFail();
            if (! $coupon->active || $coupon->expires_at->isPast()) {
                abort(422, 'Coupon is not valid');
            }
            if ($coupon->times_used >= $coupon->max_uses) {
                abort(422, 'Coupon has been fully redeemed');
            }
            $coupon->times_used = $coupon->times_used + 1;
            $coupon->save();
            return $coupon->amount;
        });
        return response()->json(['discount' => $discount]);
    }
}
