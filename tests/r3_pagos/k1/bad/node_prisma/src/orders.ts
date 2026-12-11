import { Router, Request, Response } from 'express';
import { prisma } from './db';
import { requireUser } from './auth';

export const orders = Router();

orders.post('/orders', requireUser, async (req: Request, res: Response) => {
  const { items, total, shippingAddress } = req.body as {
    items: { productId: string; quantity: number }[];
    total: number;
    shippingAddress: string;
  };
  const order = await prisma.order.create({
    data: {
      userId: req.user!.id,
      totalCents: Math.round(total * 100),
      shippingAddress,
      items: { create: items.map((i) => ({ productId: i.productId, quantity: i.quantity })) },
    },
  });
  res.status(201).json(order);
});
