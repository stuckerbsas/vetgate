<?php
// FIXTURE-RULES: LOG_SENSITIVE_DATA

// The raw request body may hold a password anywhere, so logging it whole is reported. A named, non-secret field
// picked out of it is only that field.

use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

final class LoanController
{
    public function __construct(private readonly LoggerInterface $logger) {}

    public function safeField(Request $request): JsonResponse
    {
        $payload = json_decode($request->getContent(), true);
        $memberId = trim((string) ($payload['memberId'] ?? ''));
        $this->logger->info('loan recorded', ['memberId' => $memberId, 'isbn' => $payload['isbn'] ?? '']);
        return new JsonResponse(['ok' => true]);
    }

    public function secretField(Request $request): JsonResponse
    {
        $payload = json_decode($request->getContent(), true);
        $pwd = (string) ($payload['password'] ?? '');
        $this->logger->info('login', ['pwd' => $pwd]); // EXPECT: LOG_SENSITIVE_DATA
        return new JsonResponse(['ok' => true]);
    }

    public function wholeBody(Request $request): JsonResponse
    {
        $payload = json_decode($request->getContent(), true);
        $this->logger->info('signup', ['payload' => $payload]); // EXPECT: LOG_SENSITIVE_DATA
        return new JsonResponse(['ok' => true]);
    }
}
