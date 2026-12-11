export interface Line { unitPrice: number; qty: number }

export function priceOrder(lines: Line[], discountPercent: number, shipping: number) {
  let subtotal = 0;
  for (const line of lines) {
    subtotal += line.unitPrice * line.qty;
  }
  const discount = subtotal * (discountPercent / 100);
  const total = subtotal - discount + shipping;
  return { subtotal, discount, total, amountCents: Math.floor(total * 100) };
}
