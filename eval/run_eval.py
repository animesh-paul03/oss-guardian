"""Run the claim check on every labeled report and score it.

Usage (from the repo root):
    python eval/run_eval.py --curl-src ../curl

The score that matters most is "real reports wrongly flagged": it must be 0.
A tool that hides one real vulnerability does more harm than good.
"""
import argparse
import csv
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from guardian.extract import extract          # noqa: E402
from guardian.claim_check import SourceTree, check  # noqa: E402


def load_reports(dataset_dir):
    reports = []
    for path in sorted(glob.glob(os.path.join(dataset_dir, "*", "*.json"))):
        with open(path, encoding="utf-8") as f:
            reports.append(json.load(f))
    return reports


def report_text(rep, fulltext_dir):
    """Prefer the full downloaded text; fall back to the excerpt in the JSON."""
    p = os.path.join(fulltext_dir, f"{rep.get('h1_report_id')}.md")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            return f.read(), "full"
    return rep["report_title"] + "\n" + rep["report_text"], "excerpt"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--curl-src", required=True, help="path to a git clone of curl")
    ap.add_argument("--dataset", default="dataset")
    ap.add_argument("--out", default="eval/results.csv")
    a = ap.parse_args()
    fulltext_dir = os.path.join(a.dataset, "fulltext")

    rows, trees = [], {}
    for rep in load_reports(a.dataset):
        text, source = report_text(rep, fulltext_dir)
        day = rep.get("submitted_at")
        if day not in trees:
            trees[day] = SourceTree(a.curl_src, day)
        res = check(extract(text), trees[day])
        rows.append({"id": rep["id"], "label": rep["label"], "verdict": res.verdict,
                     "text": source, "checked": res.checked_files + res.checked_symbols,
                     "reasons": " | ".join(res.reasons), "commit": res.commit})

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print(f"{'id':16} {'label':10} {'verdict':13} text     reasons")
    for r in rows:
        print(f"{r['id']:16} {r['label']:10} {r['verdict']:13} {r['text']:8} {r['reasons'][:70]}")

    def n(label, verdict):
        return sum(1 for r in rows if r["label"] == label and r["verdict"] == verdict)
    fakes = sum(1 for r in rows if r["label"] == "fake")
    reals = sum(1 for r in rows if r["label"] == "real")
    print("\n=== Score ===")
    print(f"Fake reports caught (contradicted):  {n('fake','contradicted')} of {fakes}")
    print(f"Fake reports with nothing to check:  {n('fake','unclear')} of {fakes}")
    print(f"Real reports wrongly flagged:        {n('real','contradicted')} of {reals}   <- must be 0")
    print(f"Real reports with nothing to check:  {n('real','unclear')} of {reals}")
    texts = {r['text'] for r in rows}
    if texts == {"excerpt"}:
        print("\nNote: only report excerpts were used. Run tools/fetch_full_text.py for full texts.")
    print(f"Details saved to {a.out}")


if __name__ == "__main__":
    main()
