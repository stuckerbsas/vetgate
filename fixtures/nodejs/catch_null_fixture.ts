// FIXTURE-RULES: CATCH_RETURNS_NULL
export class VendorRepository {
  async findVendorByTaxId(taxId: string) {
    try {
      const result = await this.pool.query('SELECT * FROM vendors WHERE tax_id = $1', [taxId]);
      return result.rows[0] ?? null;
    } catch { // EXPECT: CATCH_RETURNS_NULL
      return null;
    }
  }

  async findLogged(taxId: string) {
    try {
      return await this.pool.query('SELECT 1', [taxId]);
    } catch (err) {
      logger.error(err);
      return null; // SAFE: logged
    }
  }

  parse(text: string) {
    try {
      return JSON.parse(text);
    } catch {
      return null; // SAFE: not a data / remote call
    }
  }

  async probe(url: string) {
    try {
      return await fetch(url);
    } catch {
      // offline is expected here: the caller treats null as "no network"
      return null;
    }
  }
}
