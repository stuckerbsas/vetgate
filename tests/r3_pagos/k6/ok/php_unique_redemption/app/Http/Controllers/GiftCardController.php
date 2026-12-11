<?php

namespace App\Http\Controllers;

use App\Models\GiftCard;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class GiftCardController extends Controller
{
    public function claim(Request $request)
    {
        $card = GiftCard::where('code', $request->code)->first();
        if ($card === null || $card->redeemed) {
            return response()->json(['error' => 'Invalid or used code'], 422);
        }
        try {
            DB::transaction(function () use ($card, $request) {
                DB::table('gift_card_redemptions')->insert(['gift_card_id' => $card->id, 'user_id' => $request->user()->id]);
                $card->redeemed = true;
                $card->save();
                $request->user()->increment('credit_cents', $card->value_cents);
            });
        } catch (UniqueConstraintViolationException $e) {
            return response()->json(['error' => 'Already redeemed'], 409);
        }
        return response()->json(['credited' => $card->value_cents]);
    }
}
