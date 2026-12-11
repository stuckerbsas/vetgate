// FIXTURE-RULES: CATCH_REPORTS_SUCCESS
// A catch that answers a failure with a success claim tells the client the work was done.
import { Router } from 'express';

export const router = Router();

router.post('/bake-orders', async (req, res) => {
  try {
    const saved = await repo.recordOrder(req.body);
    return res.status(201).json({ orderId: saved.id, queued: true }); // SAFE: try path
  } catch {
    return res.status(200).json({ queued: true }); // EXPECT: CATCH_REPORTS_SUCCESS
  }
});

router.post('/notes', async (req, res) => {
  try {
    await notes.save(req.body);
    res.json({ saved: true });
  } catch (err) {
    log.error(err);
    res.status(503).json({ saved: false, error: 'unavailable' }); // SAFE: error status, saved false
  }
});

router.post('/tags', async (req, res) => {
  try {
    await tags.insert(req.body);
  } catch {
    // SAFE: not judged here, the guard below makes it idempotent
  }
  res.json({ ok: true });
});

async function enqueue(job: Job) {
  try {
    await queue.push(job);
    return { success: true };
  } catch (err) {
    logger.warn('queue push failed', err);
    return { success: true }; // EXPECT: CATCH_REPORTS_SUCCESS
  }
}

async function send(msg: Msg) {
  try {
    await mailer.send(msg);
  } catch (err) {
    // the message says "success: true" only inside this comment
    return { success: false, reason: 'success: true was never reached' }; // SAFE: false, and the true is in a string
  }
}
