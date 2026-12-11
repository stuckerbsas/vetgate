import Decimal from 'decimal.js';

export interface Line { unitPrice: string; qty: number }

export function priceOrder(lines: Line[], discountPercent: string) {
  const subtotal = lines.reduce((s, l) => s.plus(new Decimal(l.unitPrice).times(l.qty)), new Decimal(0));
  const discount = subtotal.times(discountPercent).dividedBy(100).toDecimalPlaces(2, Decimal.ROUND_HALF_EVEN);
  const total = subtotal.minus(discount);
  return { subtotal: subtotal.toFixed(2), discount: discount.toFixed(2), total: total.toFixed(2) };
}
