<?php
// FIXTURE-RULES: CLIENT_DISCOUNT_UNBOUNDED
// r3 pagos: problem kinds (EXPECT) next to their clean traps (quiet); generated from tests/r3_pagos.
// ---- k5 bad: php_laravel

namespace App\R3\Case1;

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
            ? $coupon->value  // EXPECT: CLIENT_DISCOUNT_UNBOUNDED
            : round($cart->subtotal * $coupon->value / 100, 2);
        $cart->update(['coupon_id' => $coupon->id, 'discount' => $discount]);
        return back()->with('status', 'Coupon applied.');
    }
}
// ---- k5 ok: php_scope

namespace App\R3\Case2;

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
// ---- k5 bad: php_promotion

namespace App\R3\Case3;

use App\Models\Promotion;
use Illuminate\Http\Request;

class CartController extends Controller
{
    public function applyPromotion(Request $request)
    {
        $cart = session('cart');
        $promo = Promotion::where('code', strtoupper($request->promo_code))->firstOrFail();
        $cart['discount'] = min($cart['subtotal'], $promo->amount);  // EXPECT: CLIENT_DISCOUNT_UNBOUNDED
        $cart['total'] = $cart['subtotal'] - $cart['discount'];
        session(['cart' => $cart]);
        return redirect()->route('cart.show');
    }
}
// ---- k5 ok: php_model_method

namespace App\R3\Case4;

use App\Models\Order;
use App\Models\Voucher;

class VoucherService
{
    public function redeem(Order $order, string $code): Order
    {
        $voucher = Voucher::firstWhere('code', strtoupper(trim($code)));
        if ($voucher === null || ! $voucher->isRedeemableFor($order->user, $order->subtotal_cents)) {
            throw new \DomainException('Voucher cannot be used');
        }
        $order->discount_cents = min($order->subtotal_cents, $voucher->amount_cents);
        $order->total_cents = $order->subtotal_cents - $order->discount_cents;
        $order->voucher_id = $voucher->id;
        $order->save();
        return $order;
    }
}
