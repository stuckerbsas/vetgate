import { Request, Response } from 'express';
import { prisma } from '../db';

export async function applyPromo(req: Request, res: Response) {
  const { orderId, promoCode } = req.body;
  const order = await prisma.order.findUniqueOrThrow({ where: { id: orderId, userId: req.user.id } });
  const promo = await prisma.promotion.findFirst({ where: { code: promoCode, active: true } });
  if (!promo) return res.status(400).json({ error: 'Unknown promotion' });
  const discountCents = promo.type === 'percent'
    ? Math.round(order.subtotalCents * promo.value / 100)
    : promo.value;
  await prisma.order.update({
    where: { id: order.id },
    data: { discountCents, totalCents: order.subtotalCents - discountCents, promotionId: promo.id },
  });
  res.json({ discountCents });
}
