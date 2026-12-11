import axios from 'axios';
import { Request, Response } from 'express';
import { db } from '../db';

const gateway = axios.create({ baseURL: 'https://api.payments-provider.example/v2', headers: { Authorization: `Bearer ${process.env.GATEWAY_KEY}` } });

export async function captureOrder(req: Request, res: Response) {
  const order = await db.order.findUniqueOrThrow({ where: { id: req.params.id } });
  const { data } = await gateway.post('/payments', {
    amount: order.totalCents,
    currency: order.currency,
    card_token: req.body.cardToken,
    capture: true,
  });
  await db.order.update({ where: { id: order.id }, data: { status: 'PAID', paymentId: data.id } });
  res.json({ paymentId: data.id });
}
