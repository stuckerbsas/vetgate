using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/vouchers")]
public sealed class VoucherController : ControllerBase
{
    private readonly ShopDbContext _db;

    [HttpPost("{code}/redeem")]
    public async Task<IActionResult> Redeem(string code, CancellationToken ct)
    {
        var voucher = await _db.Vouchers.SingleOrDefaultAsync(v => v.Code == code, ct);
        if (voucher is null || voucher.IsRedeemed || voucher.ExpiresAt < DateTime.UtcNow) return BadRequest();
        var account = await _db.Accounts.SingleAsync(a => a.UserId == User.GetUserId(), ct);
        account.CreditCents += voucher.ValueCents;
        voucher.IsRedeemed = true;
        voucher.RedeemedBy = account.UserId;
        await _db.SaveChangesAsync(ct);
        return Ok(new { account.CreditCents });
    }
}
