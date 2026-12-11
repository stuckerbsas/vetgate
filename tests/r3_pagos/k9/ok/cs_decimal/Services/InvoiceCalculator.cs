public sealed class InvoiceCalculator
{
    public InvoiceTotals Calculate(IReadOnlyList<InvoiceLine> lines, decimal taxRate, string currency)
    {
        decimal subtotal = lines.Sum(l => l.UnitPrice * l.Quantity);
        decimal tax = Math.Round(subtotal * taxRate, 2, MidpointRounding.ToEven);
        decimal total = subtotal + tax;
        long amountMinor = (long)(total * 100m);
        return new InvoiceTotals(subtotal, tax, total, amountMinor, currency);
    }
}
