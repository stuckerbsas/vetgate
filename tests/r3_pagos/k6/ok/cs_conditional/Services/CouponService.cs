using Microsoft.EntityFrameworkCore;

public sealed class CouponService
{
    private readonly ShopDbContext _db;

    public async Task<decimal> RedeemAsync(string code, Guid userId, decimal subtotal, CancellationToken ct)
    {
        await using var tx = await _db.Database.BeginTransactionAsync(ct);
        var coupon = await _db.Coupons.AsNoTracking().SingleOrDefaultAsync(c => c.Code == code, ct)
            ?? throw new InvalidOperationException("Unknown coupon");
        if (!coupon.IsActive || coupon.ExpiresAt < DateTime.UtcNow || subtotal < coupon.MinSubtotal)
            throw new InvalidOperationException("Not applicable");
        if (coupon.UsedCount >= coupon.MaxUses) throw new InvalidOperationException("Exhausted");
        var rows = await _db.Coupons
            .Where(c => c.Id == coupon.Id && c.UsedCount < c.MaxUses)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.UsedCount, c => c.UsedCount + 1), ct);
        if (rows == 0) throw new InvalidOperationException("Exhausted");
        _db.CouponRedemptions.Add(new CouponRedemption { CouponId = coupon.Id, UserId = userId });
        await _db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return Math.Round(subtotal * coupon.PercentOff / 100m, 2, MidpointRounding.ToEven);
    }
}
