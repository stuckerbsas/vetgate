<?php

namespace App\Services;

use App\Models\Order;
use App\Models\Voucher;

class VoucherService
{
    public function redeem(Order $order, string $code): Order
    {
        $voucher = Voucher::firstWhere('code', strtoupper(trim($code)));
        if ($voucher === null || ! $voucher->is_active) {
            throw new \DomainException('Voucher not found');
        }
        $order->discount_cents = min($order->subtotal_cents, $voucher->amount_cents);
        $order->total_cents = $order->subtotal_cents - $order->discount_cents;
        $order->voucher_id = $voucher->id;
        $order->save();
        return $order;
    }
}
