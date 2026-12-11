const db = require('../db');

module.exports = function register(app) {
  app.post('/api/payments/notify', async (req, res) => {
    const { userId, credits, status } = req.body;
    if (status === 'succeeded') {
      await db.query('UPDATE accounts SET credits = credits + $1 WHERE user_id = $2', [credits, userId]);
      await db.query("UPDATE subscriptions SET active = true WHERE user_id = $1", [userId]);
    }
    res.status(200).send('ok');
  });
};
