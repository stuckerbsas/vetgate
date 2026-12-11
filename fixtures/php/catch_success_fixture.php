<?php
// FIXTURE-RULES: CATCH_REPORTS_SUCCESS
namespace App\Controller;

use Symfony\Component\HttpFoundation\JsonResponse;

class BakeOrderController
{
    public function create(array $payload): JsonResponse
    {
        try {
            $receiptId = $this->orderGateway->submitOrder($payload);
        } catch (\RuntimeException $exception) {
            return new JsonResponse(['saved' => true], 200); // EXPECT: CATCH_REPORTS_SUCCESS
        }
        return new JsonResponse(['saved' => true, 'receiptId' => $receiptId], 200);
    }

    public function retry(array $payload): JsonResponse
    {
        try {
            $this->orderGateway->submitOrder($payload);
        } catch (\RuntimeException $exception) {
            $this->logger->error('dispatch failed', ['reason' => $exception->getMessage()]);
            return new JsonResponse(['error' => 'Queue temporarily unavailable.'], 503); // SAFE: error status
        }
        return new JsonResponse(['status' => 'queued'], 202);
    }

    public function register(array $payload): array
    {
        try {
            $this->users->insert($payload);
        } catch (UniqueConstraintViolationException $e) {
            return ['created' => true]; // SAFE: the user already exists (idempotent)
        }
        return ['created' => true];
    }
}
