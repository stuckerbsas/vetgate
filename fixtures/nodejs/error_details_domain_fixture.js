// FIXTURE-RULES: EXCEPTION_DETAILS_IN_RESPONSE
// A specific (domain / validation) error narrowed with instanceof and answered with an explicit 4xx carries a message
// meant for the client. Generic errors, 5xx answers and stacks are still reported. Request data is not an error.
const express = require("express");
const router = express.Router();

router.post("/bids/:id", async (req, res, next) => {
  try {
    res.json(await bids.place(req.params.id, req.body));
  } catch (err) {
    if (err instanceof PricingMismatchError) {
      return res.status(422).json({ error: err.message }); // SAFE: domain error, 422
    }
    if (err instanceof TypeError) {
      return res.status(400).json({ error: err.message }); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    }
    next(err);
  }
});

router.post("/orders", async (req, res) => {
  try {
    res.json(await orders.create(req.body));
  } catch (err) {
    if (!(err instanceof ValidationError)) throw err;
    res.status(400).json({ error: err.message }); // SAFE: narrowed by the rethrow above
  }
});

router.post("/refunds", async (req, res) => {
  try {
    res.json(await refunds.create(req.body));
  } catch (err) {
    res.status(500).json({ error: err.message }); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
  }
});

router.post("/notes", async (req, res) => {
  try {
    res.json(await notes.create(req.body));
  } catch (err) {
    if (err instanceof NoteRejectedError) {
      return res.status(409).json({ error: err.stack }); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
    }
    throw err;
  }
});

export async function GET(request) {
  const url = new URL(request.url);
  const accountId = url.searchParams.get("accountId");
  const rows = await db.query("SELECT id FROM invoices WHERE account_id = $1", [accountId]);
  return Response.json({ accountId, invoices: rows }); // SAFE: request data, not an error detail
}

module.exports = router;
