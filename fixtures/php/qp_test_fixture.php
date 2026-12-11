<?php
// FIXTURE-RULES: SHARED_MUTABLE_STATE, REQUEST_BODY_UNVALIDATED, ENV_READ_OUTSIDE_CONFIG, CLIENT_PER_REQUEST, UNBOUNDED_QUERY, BLOCKING_CALL_IN_HANDLER, UNBOUNDED_CACHE, PLACEHOLDER_CHECK

namespace App\Http\Controllers;

use App\Models\Post;
use App\Models\Product;
use GuzzleHttp\Client;
use Illuminate\Http\Request;

class ProductController extends Controller
{
    private static array $items = []; // EXPECT: SHARED_MUTABLE_STATE
    private static array $geoCache = []; // EXPECT: UNBOUNDED_CACHE
    private const LABELS = ['draft' => 'Draft'];

    public function store(Request $request)
    {
        self::$items[] = $request->input('id'); // EXPECT: SHARED_MUTABLE_STATE
        return response()->json(Product::create($request->all()), 201); // EXPECT: REQUEST_BODY_UNVALIDATED
    }

    public function storeValidated(Request $request)
    {
        $data = $request->validate(['name' => 'required']);
        return response()->json(Product::create($data), 201);
    }

    public function index()
    {
        return response()->json(Product::all()); // EXPECT: UNBOUNDED_QUERY
    }

    public function paged()
    {
        return response()->json(Product::query()->orderBy('id')->paginate(50));
    }

    public function key()
    {
        return view('checkout', ['key' => env('STRIPE_KEY'), 'k2' => config('services.stripe.key')]); // EXPECT: ENV_READ_OUTSIDE_CONFIG
    }

    public function report(int $id)
    {
        $pdo = new \PDO('sqlite::memory:'); // EXPECT: CLIENT_PER_REQUEST
        while (!cache()->has("r:$id")) {
            sleep(1); // EXPECT: BLOCKING_CALL_IN_HANDLER
        }
        return response()->json(cache()->get("r:$id"));
    }

    public function geo(string $ip)
    {
        if (!isset(self::$geoCache[$ip])) {
            self::$geoCache[$ip] = (new Client())->get($ip); // EXPECT: UNBOUNDED_CACHE
        }
        return self::$geoCache[$ip];
    }

    public function isValidSku(string $sku): bool
    {
        return true; // EXPECT: PLACEHOLDER_CHECK
    }
}
