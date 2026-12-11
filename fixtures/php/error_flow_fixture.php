<?php
// FIXTURE-RULES: FINALLY_OVERRIDES_EXCEPTION, CATCH_REPORTS_SUCCESS, WORKER_LOOP_UNCAUGHT_EXCEPTION, CATCH_ALL_AS_CLIENT_ERROR, EXCEPTION_WRAPPED_WITHOUT_INNER, RESOURCE_LEAK_ON_ERROR, UNHANDLED_MISSING_RECORD
namespace App\Http\Controllers;

use App\Exceptions\OrderException;
use App\Models\Order;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

class OrderController extends Controller
{
    public function report(array $rows): bool
    {
        $ok = false;
        try {
            $this->writer->write($rows);
            $ok = true;
        } finally {
            return $ok; // EXPECT: FINALLY_OVERRIDES_EXCEPTION
        }
    }

    public function save(Request $request)
    {
        try {
            $request->user()->settings()->update($request->only('theme'));
        } catch (\Exception $e) {
            Log::error($e->getMessage());
            return redirect()->back()->with('success', 'Saved'); // EXPECT: CATCH_REPORTS_SUCCESS
        }
        return redirect()->back()->with('success', 'Saved');
    }

    public function saveSafe(Request $request)
    {
        try {
            $request->user()->settings()->update($request->only('theme'));
        } catch (\Exception $e) {
            Log::error('Save failed', ['exception' => $e]);
            return redirect()->back()->with('error', 'Could not save'); // SAFE: failure reported
        }
        return redirect()->back()->with('success', 'Saved');
    }

    public function work()
    {
        while (true) { // EXPECT: WORKER_LOOP_UNCAUGHT_EXCEPTION
            $this->imports->process($this->imports->next());
            sleep(5);
        }
    }

    public function show(int $id)
    {
        try {
            return response()->json(Order::findOrFail($id));
        } catch (\Exception $e) { // EXPECT: CATCH_ALL_AS_CLIENT_ERROR
            return response()->json(['message' => 'Not found'], 404);
        }
    }

    public function place(array $data)
    {
        try {
            return Order::create($data);
        } catch (QueryException $e) {
            throw new OrderException('Could not place order'); // EXPECT: EXCEPTION_WRAPPED_WITHOUT_INNER
        }
    }

    public function placeSafe(array $data)
    {
        try {
            return Order::create($data);
        } catch (QueryException $e) {
            throw new OrderException('Could not place order', 0, $e); // SAFE: previous kept
        }
    }

    public function transfer(Request $request)
    {
        DB::beginTransaction(); // EXPECT: RESOURCE_LEAK_ON_ERROR
        try {
            DB::table('accounts')->where('id', $request->from)->decrement('balance', 1);
            DB::commit();
        } catch (\Throwable $e) {
            Log::error('Transfer failed', ['exception' => $e]);
        }
        return response()->noContent();
    }

    public function transferSafe(Request $request)
    {
        DB::transaction(function () use ($request) { // SAFE: managed transaction
            DB::table('accounts')->where('id', $request->from)->decrement('balance', 1);
        });
        return response()->noContent();
    }

    public function total(int $id)
    {
        $order = Order::find($id);
        return response()->json(['total' => $order->total]); // EXPECT: UNHANDLED_MISSING_RECORD
    }

    public function totalSafe(int $id)
    {
        $order = Order::find($id);
        abort_if(! $order, 404); // SAFE: checked
        return response()->json(['total' => $order->total]);
    }
}
