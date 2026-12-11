<?php

namespace App\Http\Controllers;

use App\Models\GiftCard;
use Illuminate\Http\Request;

class GiftCardController extends Controller
{
    public function claim(Request $request)
    {
        $card = GiftCard::where('code', $request->code)->first();
        if ($card === null || $card->redeemed) {
            return response()->json(['error' => 'Invalid or used code'], 422);
        }
        $request->user()->increment('credit_cents', $card->value_cents);
        $card->redeemed = true;
        $card->redeemed_by = $request->user()->id;
        $card->save();
        return response()->json(['credited' => $card->value_cents]);
    }
}
