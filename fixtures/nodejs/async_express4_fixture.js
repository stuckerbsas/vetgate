// FIXTURE-RULES: ASYNC_NO_TRY_CATCH
// No package.json pins Express 4 here (the fixture walk sees the vetgate repo): the Express version is unknown, and
// Express 5 forwards a rejected await to the error middleware, so nothing is reported (r1-err). With "express": "^4"
// in package.json the first handler is reported: tests/test_projectfacts.py::test_express_version_in_package_json.
const express = require("express");
const router = express.Router();

// QUIET: Express version unknown
router.post("/invoices", async (req, res) => {
  const invoice = await billing.create(req.body);
  res.status(201).json(invoice);
});

// SAFE: local try/catch forwards to next(err)
router.get("/invoices/:id", async (req, res, next) => {
  try {
    res.json(await billing.find(req.params.id));
  } catch (err) {
    next(err);
  }
});

// SAFE: no await, nothing to reject inside the handler
router.get("/health", async (req, res) => {
  res.send("ok");
});

module.exports = router;
