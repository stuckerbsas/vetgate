# Honest evaluation: what this gate catches, and what it doesn't

This is a deterministic, rule-based security/quality gate for LLM-written code.
After measuring it against real bugs, here is where it helps and where it does not —
written down so nobody wastes time expecting what it can't do.

## The short version

- It is good at **syntax-shaped flaws**: SQL built by string concatenation, `eval`,
  hardcoded secrets, weak crypto, missing security headers.
- It is weak at the bug class that modern coding agents actually produce:
  **business-logic omissions** — "the asked-for case is guarded, the one next door isn't."
  A rule can't know that *this* route also needs a permission check; that lives in the
  product's domain, not in the code's shape.

## A worked demo (throwaway app, no private data)

We built a small e-commerce app (a candle shop) with a strong model, carefully, then
attacked it and reviewed every line. The app was solid on everything this gate checks:
parametrized SQL, escaped templates, strict CSP, atomic stock, ownership checks, scrypt.

Two real defects were found — both business-logic, neither syntactic:

1. **Fail-open test-payment path.** A "simulated payment" route stayed enabled unless an
   environment variable was set to production. A customer could mark their own order *paid*
   without paying; it then showed up in the owner's dashboard as ready to ship.
2. **A neighboring route lost its CSRF token check.** The multipart branch deferred the
   token check to a later middleware that two routes called and a third (delete) did not.
   (Low severity in practice: an Origin check and SameSite cookies still stopped a browser
   attack — but the token layer itself was defeated on that route.)

Running the gate over the same app produced **8 medium-severity findings, all false
positives** (guarded redirects, bound SQL, an intentional unauthenticated webhook, a CLI
tool printing a password on purpose) — and flagged **neither real defect.**

## What to take from it

- Use this gate for what it is: a cheap, deterministic catch for the classic syntactic
  classes. Keep its false-positive budget tight.
- Do **not** expect it to find authorization or business-rule bugs. For those, the leverage
  is upstream: pin down the domain rules (who may do what, who owns what) *before* the code
  is written, and review against those rules — not against code shape.
- Measure honestly: fix the target metric before the run, test on code the rules never saw,
  and count the misses, not just the hits.
