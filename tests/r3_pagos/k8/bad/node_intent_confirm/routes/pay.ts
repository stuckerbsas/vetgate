import { Router } from 'express';
import Stripe from 'stripe';
import { db } from '../db';

const stripe = new Stripe(process.env.STRIPE_KEY!);
export const pay = Router();

pay.post('/orders/:id/charge', async (req, res) => {
  const order = await db.order.findUniqueOrThrow({ where: { id: req.params.id } });
  const intent = await stripe.paymentIntents.create({
    amount: order.totalCents,
    currency: order.currency,
    customer: order.stripeCustomerId,
    payment_method: req.body.paymentMethodId,
    confirm: true,
  });
  res.json({ status: intent.status });
});
