<?php
// FIXTURE-RULES: CHARGE_NO_IDEMPOTENCY, REFUND_UNBOUNDED, COUPON_REUSE_RACE
// r1 pagos: false-alarm shapes (quiet) next to their vulnerable twins (EXPECT).

namespace App\Billing;

use Doctrine\DBAL\LockMode;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

final class LockerGatewayClient
{
    // an optional key parameter is not a key set to null
    public function charge(int $amountCents, string $cardToken, ?string $idempotencyKey = null): array
    {
        $headers = [];
        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }
        return $this->http->request('POST', '/v1/charges', ['headers' => $headers, 'json' => ['amount' => $amountCents, 'source' => $cardToken]])->toArray();
    }
}

final class LockerRentalController
{
    public function __construct(private readonly LockerGatewayClient $gateway) {}

    public function pay(Request $request, int $id): JsonResponse
    {
        $rental = $this->rentals->find($id);
        // key passed by position, as the declaration above takes it
        $charge = $this->gateway->charge($rental->getFeeCents(), (string) $request->toArray()['card'], 'locker-' . $rental->getId());
        return new JsonResponse($charge);
    }

    public function payAgain(Request $request, int $id): JsonResponse
    {
        $rental = $this->rentals->find($id);
        $charge = $this->gateway->charge($rental->getFeeCents(), (string) $request->toArray()['card']); // EXPECT: CHARGE_NO_IDEMPOTENCY
        return new JsonResponse($charge);
    }

    public function refund(Request $request, int $id): JsonResponse
    {
        $payload = $request->toArray();
        $amountCents = (int) ($payload['amount_cents'] ?? 0);
        // bounded inside the helper, under the row lock
        $refund = $this->reserveRefund($id, $amountCents);
        $result = $this->gateway->refund($refund->getChargeId(), $amountCents);
        return new JsonResponse($result);
    }

    public function refundOpen(Request $request, int $id): JsonResponse
    {
        $payload = $request->toArray();
        $amountCents = (int) ($payload['amount_cents'] ?? 0);
        $refund = $this->recordRefund($id, $amountCents);
        $result = $this->gateway->refund($refund->getChargeId(), $amountCents); // EXPECT: REFUND_UNBOUNDED
        return new JsonResponse($result);
    }

    private function reserveRefund(int $id, int $amountCents): LockerRefund
    {
        return $this->em->wrapInTransaction(function () use ($id, $amountCents): LockerRefund {
            $payment = $this->em->find(LockerPayment::class, $id, LockMode::PESSIMISTIC_WRITE);
            if ($amountCents > $payment->getCapturedCents() - $payment->getRefundedCents()) {
                throw new \DomainException('Refund exceeds the captured amount');
            }
            $payment->setRefundedCents($payment->getRefundedCents() + $amountCents);
            return new LockerRefund($payment, $amountCents);
        });
    }

    private function recordRefund(int $id, int $amountCents): LockerRefund
    {
        $payment = $this->em->find(LockerPayment::class, $id);
        return new LockerRefund($payment, $amountCents);
    }
}

final class LockerVoucherRedeemer
{
    // Doctrine pessimistic lock inside the transaction: the check and the write cannot interleave
    public function redeem(string $code): void
    {
        $this->em->wrapInTransaction(function () use ($code) {
            $voucher = $this->vouchers->findOneBy(['code' => $code], lockMode: LockMode::PESSIMISTIC_WRITE);
            if ($voucher->getRedeemedAt() !== null) {
                throw new \DomainException('used');
            }
            $voucher->setRedeemedAt(new \DateTimeImmutable());
        });
    }
}
