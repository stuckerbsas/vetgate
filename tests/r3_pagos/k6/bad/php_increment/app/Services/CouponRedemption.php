<?php

namespace App\Services;

use App\Models\Coupon;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class CouponRedemption
{
    public function apply(User $user, string $code, int $subtotal): int
    {
        $coupon = Coupon::where('code', $code)->first();
        if (! $coupon || now()->gt($coupon->valid_until) || $subtotal < $coupon->min_subtotal) {
            throw new \RuntimeException('Invalid coupon');
        }
        if ($coupon->redemptions_count >= $coupon->redemption_limit) {
            throw new \RuntimeException('Coupon limit reached');
        }
        DB::table('coupons')->where('id', $coupon->id)->increment('redemptions_count');
        return (int) round($subtotal * $coupon->percent / 100);
    }
}
