import { Router } from 'express';
import { fulfillOrder } from '../services/fulfillment';
import { prisma } from '../db';

export const paypalWebhook = Router();

paypalWebhook.post('/paypal/webhook', async (req, res) => {
  const { event_type, resource } = req.body;
  if (event_type === 'PAYMENT.CAPTURE.COMPLETED') {
    const orderId = resource.custom_id;
    await prisma.order.update({ where: { id: orderId }, data: { paymentStatus: 'COMPLETED' } });
    await fulfillOrder(orderId);
  }
  res.sendStatus(200);
});
