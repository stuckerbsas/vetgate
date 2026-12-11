<?php

namespace App\Services;

use App\Models\Promo;
use Illuminate\Support\Facades\DB;

class PromoService
{
    public function use(string $code, int $userId): Promo
    {
        return DB::transaction(function () use ($code, $userId) {
            $promo = Promo::where('code', $code)->firstOrFail();
            if (! $promo->active || $promo->ends_at < now()) {
                throw new \DomainException('Promo expired');
            }
            if ($promo->uses >= $promo->max_uses) {
                throw new \DomainException('Promo exhausted');
            }
            $promo->uses = $promo->uses + 1;
            $promo->save();
            DB::table('promo_uses')->insert(['promo_id' => $promo->id, 'user_id' => $userId]);
            return $promo;
        });
    }
}
