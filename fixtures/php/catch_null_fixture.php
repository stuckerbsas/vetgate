<?php
// FIXTURE-RULES: CATCH_RETURNS_NULL, ERROR_SUPPRESSED_CALL
namespace App\Vendors;

final class PdoVendorRepository
{
    public function findByTaxId(string $taxId): ?array
    {
        try {
            $stmt = $this->pdo->prepare('SELECT * FROM vendors WHERE tax_id = :t');
            $stmt->execute(['t' => $taxId]);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            return $row === false ? null : $row; // SAFE: null only when no row
        } catch (\PDOException $e) { // EXPECT: CATCH_RETURNS_NULL
            return null;
        }
    }

    public function findCached(string $taxId): ?array
    {
        try {
            return $this->pdo->query('SELECT * FROM vendors')->fetch();
        } catch (\PDOException $e) {
            $this->logger->error('vendor lookup failed', ['e' => $e]);
            return null; // SAFE: logged
        }
    }

    public function parse(string $json): ?array
    {
        try {
            return json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return null; // SAFE: no data / remote call, a parse failure means "no value"
        }
    }

    public function byId(int $id): ?array
    {
        try {
            return $this->repo->find($id);
        } catch (VendorNotFoundException $e) {
            return null; // SAFE: a specific not-found exception
        }
    }

    public function notify(string $to, string $body, string $hook): void
    {
        @mail($to, 'Invoice', $body); // EXPECT: ERROR_SUPPRESSED_CALL
        @file_get_contents($hook); // EXPECT: ERROR_SUPPRESSED_CALL
        @unlink('/tmp/invoice.lock'); // SAFE: cleanup
        $sent = @mail($to, 'Copy', $body); // SAFE: result checked below
        if ($sent === false) {
            throw new \RuntimeException('mail failed');
        }
    }
}
