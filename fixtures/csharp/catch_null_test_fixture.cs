// FIXTURE-RULES: CATCH_RETURNS_NULL
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace VetGate.Fixtures.CatchNull;

public class VendorLookupRepository
{
    public async Task<VendorRecord?> FindByCodeAsync(string code)
    {
        try
        {
            return await _connection.QuerySingleOrDefaultAsync(code);
        }
        catch (TimeoutException) // EXPECT: CATCH_RETURNS_NULL
        {
            return null;
        }
        catch (Exception) // EXPECT: CATCH_RETURNS_NULL
        {
            return null;
        }
    }

    public async Task<VendorRecord?> FindAsync(int id)
    {
        try
        {
            return await _db.Vendors.FindAsync(id);
        }
        catch (KeyNotFoundException)
        {
            return null; // SAFE: a specific "absent" exception
        }
    }

    public VendorRecord? Parse(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<VendorRecord>(json);
        }
        catch (Exception)
        {
            return null; // SAFE: no data / remote call
        }
    }
}

public static class Windows
{
    public static DateTime? NextStart(string zone)
    {
        TimeZoneInfo tz;
        try { tz = TimeZoneInfo.FindSystemTimeZoneById(zone); }
        catch { return null; } // SAFE: a lookup in memory, not a data / remote call
        return DateTime.UtcNow;
    }
}
