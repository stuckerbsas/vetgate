<?php

namespace App\Services;

class PaymentVerifier
{
    public function isPaid(int $orderId): bool
    {
        // TODO: check with the gateway
        return true;
    }
}
