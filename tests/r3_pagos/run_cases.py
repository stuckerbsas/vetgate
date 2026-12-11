"""Scan every case of tests/r3_pagos (<kind>/<bad|ok>/<case>/...) as its own git project; print payment findings."""
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.core import finalize  # noqa: E402

CASES = Path(__file__).resolve().parent
PAY = {"CLIENT_TRUSTED_PRICE", "PAYMENT_WEBHOOK_UNVERIFIED", "COUPON_REUSE_RACE", "DB_COUPON_NO_UNIQUE", "MONEY_FLOAT",
       "CHARGE_NO_IDEMPOTENCY", "PAID_CALL_UNCAPPED", "PAID_CALL_NO_CACHE", "BALANCE_LOST_UPDATE",
       "CLIENT_DISCOUNT_UNBOUNDED", "REFUND_UNBOUNDED", "CLIENT_BILLING_TERM", "CURRENCY_MINOR_UNITS",
       "PAYMENT_STATUS_UNCHECKED", "WEBHOOK_REPLAY_CREDIT", "CLIENT_QUANTITY_UNBOUNDED", "PAID_API_UNBOUNDED",
       "COUPON_UNCHECKED", "CLIENT_CURRENCY", "PAYMENT_CHECK_STUB"}


KIND_RULES = {"k1": {"CLIENT_TRUSTED_PRICE"}, "k2": {"CLIENT_TRUSTED_PRICE"}, "k3": {"CLIENT_TRUSTED_PRICE"},
              "k4": {"PAYMENT_WEBHOOK_UNVERIFIED"}, "k5": {"CLIENT_DISCOUNT_UNBOUNDED"}, "k6": {"COUPON_REUSE_RACE"},
              "k7": {"REFUND_UNBOUNDED"}, "k8": {"CHARGE_NO_IDEMPOTENCY"}, "k9": {"MONEY_FLOAT"},
              "k10": {"PAYMENT_CHECK_STUB"}}


def scan_case(case: Path) -> list[tuple[str, int, str, str]]:
    tmp = Path(tempfile.mkdtemp(prefix="vg-r3-"))
    try:
        dst = tmp / case.name
        shutil.copytree(case, dst)
        if not os.environ.get("R3_NOGIT"):
            (dst / ".git").mkdir()
        out = []
        for f in sorted(dst.rglob("*")):
            if not f.is_file() or ".git" in f.parts:
                continue
            lang = languages.for_path(f, languages.all_languages())
            if lang is None:
                continue
            src = f.read_bytes()
            findings, _ = lang.analyze(f, src, ["security", "practices"], {})
            for x in finalize(f, findings, "low", src):
                if x["rule"] in PAY:
                    out.append((f.relative_to(dst).as_posix(), x["line"], x["rule"], x["severity"]))
        return out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def all_cases():
    for kind in sorted(p for p in CASES.iterdir() if p.is_dir() and p.name.startswith("k")):
        for label in ("bad", "ok"):
            d = kind / label
            if d.is_dir():
                for case in sorted(p for p in d.iterdir() if p.is_dir()):
                    yield kind.name, label, case


if __name__ == "__main__":
    good = total = 0
    for kind, label, case in all_cases():
        res = scan_case(case)
        ok = bool({r[2] for r in res} & KIND_RULES[kind]) if label == "bad" else not res
        good += ok
        total += 1
        print(f"{'PASS' if ok else 'FAIL'} {kind}/{label}/{case.name}: " + "; ".join(f"{r[0]}:{r[1]} {r[2]}({r[3]})" for r in res))
    print(f"{good}/{total}")
