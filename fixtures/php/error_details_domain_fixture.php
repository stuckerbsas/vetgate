<?php
// FIXTURE-RULES: EXCEPTION_DETAILS_IN_RESPONSE
// The message of a specific (domain / validation) exception caught by type and answered with an explicit 4xx is
// meant for the client. Generic / infrastructure exceptions and responses without a 4xx are still reported.
namespace App\Http\Controllers;

use Symfony\Component\HttpFoundation\JsonResponse;

class DispatchController
{
    public function dispatch(array $items): JsonResponse
    {
        try {
            $result = $this->service->prepare($items);
        } catch (\InvalidArgumentException $exception) {
            return new JsonResponse(['error' => $exception->getMessage()], 422); // SAFE: validation error, 422
        }
        return new JsonResponse($result, 200);
    }

    public function save(array $items): JsonResponse
    {
        try {
            $result = $this->repo->save($items);
        } catch (\PDOException $e) {
            return new JsonResponse(['error' => $e->getMessage()], 400); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        }
        return new JsonResponse($result, 200);
    }

    public function cancel(int $id): JsonResponse
    {
        try {
            $this->service->cancel($id);
        } catch (OrderLockedException $e) {
            return new JsonResponse(['error' => $e->getMessage()], 500); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        }
        return new JsonResponse(['ok' => true], 200);
    }
}
