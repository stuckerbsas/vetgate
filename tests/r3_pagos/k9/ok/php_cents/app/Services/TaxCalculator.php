<?php

namespace App\Services;

class TaxCalculator
{
    public function totals(array $lines, int $taxRateBps): array
    {
        $subtotalCents = 0;
        foreach ($lines as $line) {
            $subtotalCents += $line['price_cents'] * $line['quantity'];
        }
        $taxCents = (int) round($subtotalCents * $taxRateBps / 10000, 0, PHP_ROUND_HALF_UP);
        return ['subtotal_cents' => $subtotalCents, 'tax_cents' => $taxCents, 'total_cents' => $subtotalCents + $taxCents];
    }
}
