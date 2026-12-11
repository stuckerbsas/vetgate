using Microsoft.EntityFrameworkCore;

public sealed class CouponService
{
    private readonly ShopDbContext _db;
    public CouponService(ShopDbContext db) => _db = db;

    public async Task<decimal> RedeemAsync(string code, Guid userId, decimal subtotal, CancellationToken ct)
    {
        var coupon = await _db.Coupons.SingleOrDefaultAsync(c => c.Code == code, ct)
            ?? throw new InvalidOperationException("Unknown coupon");
        if (!coupon.IsActive || coupon.ExpiresAt < DateTime.UtcNow) throw new InvalidOperationException("Expired");
        if (coupon.UsedCount >= coupon.MaxUses) throw new InvalidOperationException("Exhausted");
        coupon.UsedCount++;
        _db.CouponRedemptions.Add(new CouponRedemption { CouponId = coupon.Id, UserId = userId });
        await _db.SaveChangesAsync(ct);
        return Math.Round(subtotal * coupon.PercentOff / 100m, 2, MidpointRounding.AwayFromZero);
    }
}
