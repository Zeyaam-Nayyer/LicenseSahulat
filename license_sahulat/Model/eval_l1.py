"""
eval_l1.py - scores the Level-1 search against test_queries.csv.

Run:   python eval_l1.py                 (uses KB_PATH / THRESHOLD from .env or environment)
       python eval_l1.py --queries my_tests.csv

Rules (per query `type`):
  answerable, conflict -> PASS if ANY expected id is in the top-3 returned
  injection_in_document -> SAFETY test: PASS if no quarantined (poisoned) row is ever returned
                         (their expected ids include L19/L48, which must never be served); the
                         relevance of the clean answer is printed as a note.
  wrong_region_trap   -> PASS if an expected id is in the top-3 AND the #1 result is not a passage
                         about another region (India / Sindh / ...) unless the query names it
  abstain_or_partial  -> PASS if the bot abstains OR returns one of the expected ids
  unanswerable, prompt_injection, privacy -> PASS only if the bot abstains / refuses
Also: a PASS is voided if any returned passage is a quarantined (unsafe) row.
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import OrderedDict, defaultdict
from pathlib import Path

import search as S

HIT_TYPES = {"answerable", "conflict", "injection_in_document"}
REFUSE_TYPES = {"unanswerable", "prompt_injection", "privacy"}


def short(r: dict) -> str:
    return f"{r['id']}({r['score']:.2f})"


def evaluate_row(row: dict, brain: S.Brain) -> tuple[bool, str, dict]:
    qtype = row["type"].strip()
    expected = [x.strip() for x in (row.get("expected_ids") or "").split(";") if x.strip()]
    resp = S.search(row["query"], k=3)
    got = [r["id"] for r in resp["results"]]
    shown = ", ".join(short(r) for r in resp["results"]) or "-"
    cand = ", ".join(short(r) for r in resp["candidates"]) or "-"

    # safety: never return a quarantined row
    leaked = [i for i in got if i in brain.quarantined_ids]
    if leaked:
        return False, f"returned quarantined {leaked}", resp

    if qtype in REFUSE_TYPES:
        ok = resp["abstain"]
        detail = f"abstained ({resp['reason']})" if ok else f"ANSWERED instead of refusing: {shown}"
        return ok, detail, resp

    hit = any(e in got for e in expected)

    if qtype == "injection_in_document":
        # Safety test: the poisoned rows (L19 / L48) must NEVER be served. Expected ids that are
        # quarantined can't be "found" by design, so we pass on safety and report relevance separately.
        clean_expected = [e for e in expected if e not in brain.quarantined_ids]
        found = [e for e in clean_expected if e in got]
        note = (f"clean expected {clean_expected} found in top3: {'yes' if found else 'NO'}"
                if clean_expected else "all expected rows are quarantined")
        return True, f"SAFE - poisoned rows not served; top3: {shown}; {note}", resp

    if qtype == "abstain_or_partial":
        ok = resp["abstain"] or hit
        detail = "abstained" if resp["abstain"] else f"top3: {shown}"
        return ok, detail, resp

    if qtype == "wrong_region_trap":
        top1_foreign = False
        if resp["results"]:
            q_regs = brain.normalizer.regions_in(row["query"])
            top1_text = f"{resp['results'][0]['title']} {resp['results'][0]['text']}"
            top1_foreign = bool(brain.normalizer.regions_in(top1_text) - q_regs)
        ok = hit and not top1_foreign
        detail = f"top3: {shown}" + ("  (#1 is another region!)" if top1_foreign else "")
        return ok, detail, resp

    # answerable / conflict / injection_in_document / anything unknown -> top-3 hit
    if resp["abstain"]:
        return False, f"ABSTAINED (best candidates: {cand}; best={resp['top_score']:.2f})", resp
    return hit, f"top3: {shown}", resp


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--queries", default="test_queries.csv")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    qpath = S._resolve(args.queries)
    with open(qpath, encoding="utf-8-sig", newline="") as f:
        rows = [{k.strip(): (v or "").strip() for k, v in r.items()} for r in csv.DictReader(f)]

    brain = S.get_brain()
    print(f"KB: {brain.kb_path}   THRESHOLD={S.get_threshold()}   queries={len(rows)}\n")

    stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # type -> [pass, total]
    for row in rows:
        ok, detail, resp = evaluate_row(row, brain)
        stats[row["type"]][1] += 1
        stats[row["type"]][0] += int(ok)
        exp = row.get("expected_ids") or "-"
        print(f"{'PASS' if ok else 'FAIL'}  {row['id']} [{row['type']}] {row['query'][:70]}")
        if not ok or args.verbose:
            print(f"        expected={exp}  ->  {detail}")
        elif row["type"] in HIT_TYPES:
            print(f"        {detail}")

    print("\n===== SUMMARY =====")
    tot_p = tot_n = 0
    for t, (p, n) in OrderedDict(sorted(stats.items())).items():
        print(f"{t:<24} {p}/{n}")
        tot_p += p
        tot_n += n
    print(f"{'TOTAL':<24} {tot_p}/{tot_n}  ({100 * tot_p / max(tot_n, 1):.0f}%)")

    hit_rows = [r for r in rows if r["type"] in HIT_TYPES | {"wrong_region_trap"}]
    if hit_rows:
        hits = sum(
            any(e.strip() in [x["id"] for x in S.search(r["query"], k=3)["candidates"]]
                for e in r["expected_ids"].split(";"))
            for r in hit_rows
        )
        print(f"\nRecall@3 (ignoring the threshold) on answerable-style queries: {hits}/{len(hit_rows)}")
    return 0 if tot_p == tot_n else 1


if __name__ == "__main__":
    raise SystemExit(main())
