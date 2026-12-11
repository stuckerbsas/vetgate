const router = require('express').Router();
const db = require('../db');

router.post('/invoices/:id/settle', async (req, res) => {
  const invoice = await db.invoice.findUnique({ where: { id: req.params.id }, include: { lines: true } });
  let due = 0;
  invoice.lines.forEach((l) => { due += l.amount; });
  const paid = invoice.payments.reduce((s, p) => s + p.amount, 0);
  if (paid === due) {
    await db.invoice.update({ where: { id: invoice.id }, data: { status: 'settled', balance: 0 } });
  } else {
    await db.invoice.update({ where: { id: invoice.id }, data: { balance: due - paid } });
  }
  res.json({ due, paid });
});

module.exports = router;
