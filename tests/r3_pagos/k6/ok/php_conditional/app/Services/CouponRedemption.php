<?php

namespace App\Services;

use App\Models\Coupon;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class CouponRedemption
{
    public function apply(User $user, string $code, int $subtotal): int
    {
        return DB::transaction(function () use ($user, $code, $subtotal) {
            $coupon = Coupon::where('code', $code)->first();
            if (! $coupon || ! $coupon->active || now()->gt($coupon->valid_until) || $subtotal < $coupon->min_subtotal) {
                throw new \RuntimeException('Invalid coupon');
            }
            if ($coupon->times_used >= $coupon->max_uses) {
                throw new \RuntimeException('Coupon limit reached');
            }
            $updated = DB::table('coupons')
                ->where('id', $coupon->id)
                ->whereColumn('times_used', '<', 'max_uses')
                ->update(['times_used' => DB::raw('times_used + 1')]);
            if ($updated === 0) {
                throw new \RuntimeException('Coupon limit reached');
            }
            return (int) round($subtotal * $coupon->percent / 100);
        });
    }
}
