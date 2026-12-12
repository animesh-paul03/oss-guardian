r"""Run the claim check on every labeled report and score it.

Usage (from the repo root, Windows):
    py eval\run_eval.py --curl-src ..\curl --note "what changed since last run"

Add --holdout to score the held-out set (dataset/holdout/), which is never
used for tuning rules: that is the honest score.

Every run is kept: eval/runs/<date_time>/ holds that run's results, and
eval/history.md gets one line per run, so progress can be shown step by step.

The score that matters most is "real reports wrongly flagged": it must be 0.
A tool that hides one real vulnerability does more harm than good.
"""
import argparse
import csv
import datetime
import subprocess
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from guardian.claim_check import SourceTree  # noqa: E402
from guardian.triage import triage            # noqa: E402
from guardian.dedup import Index, Item         # noqa: E402


def load_reports(dataset_dir, holdout=False):
    reports = []
    paths = []
    base = os.path.join(dataset_dir, "holdout") if holdout else dataset_dir
    for label in ("fake", "real", "duplicate"):   # dataset/ also holds other JSON files
        paths += glob.glob(os.path.join(base, label, "*.json"))
    for path in sorted(paths):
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


_LOG = []


def out(line=""):
    """Print and remember, so each run's printout can be saved."""
    print(line)
    _LOG.append(str(line))


def _git_state():
    def g(*args):
        try:
            return subprocess.run(["git", *args], capture_output=True, text=True).stdout.strip()
        except OSError:
            return ""
    commit = g("rev-parse", "--short", "HEAD") or "no-git"
    dirty = bool(g("status", "--porcelain", "--", "guardian", "eval/run_eval.py"))
    return commit + (" + uncommitted changes" if dirty else "")


def save_run(rows, metrics, printout, note, holdout=False):
    """Keep this run forever: eval/runs/<date_time>/ and one line in eval/history.md."""
    now = datetime.datetime.now()
    stamp = now.strftime("%Y-%m-%d_%H%M%S") + ("_holdout" if holdout else "")
    run_dir = os.path.join("eval", "runs", stamp)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=[k for k in rows[0] if k != "h1"], extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    code = _git_state()
    summary = {"run": stamp, "date": now.strftime("%Y-%m-%d %H:%M:%S"), "code": code,
               "note": note, **metrics}
    with open(os.path.join(run_dir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    with open(os.path.join(run_dir, "summary.txt"), "w", encoding="utf-8") as f:
        f.write(f"Run {stamp}\nCode: {code}\nNote: {note or '-'}\n\n{printout}\n")

    hist = os.path.join("eval", "history.md")
    if not os.path.exists(hist):
        with open(hist, "w", encoding="utf-8") as f:
            f.write("# OSS Guardian evaluation history\n\n## Saved runs\n\n"
                    "| Date | Run | Code | Change | Fakes flagged | Duplicate pairs found "
                    "| Real marked invalid | Real with any flag |\n"
                    "|---|---|---|---|---|---|---|---|\n")
    m = metrics
    with open(hist, "a", encoding="utf-8") as f:
        f.write(f"| {summary['date']} | [{stamp}](runs/{stamp}/summary.txt) | {code} | {note or '-'} "
                f"| {m['fake_flagged']} of {m['fake_total']} | {m['dup_pairs_found']} of {m['dup_total']} "
                f"| {m['real_marked_invalid']} of {m['real_total']} | {m['real_any_flag']} of {m['real_total']} |\n")
    print(f"Run saved to {run_dir} and added to {hist}")


def expected_original(rep):
    d = rep.get("duplicate_of") or ""
    num = "".join(ch for ch in d.rsplit("/", 1)[-1] if ch.isdigit())
    return f"#{num}" if num else ""


def build_index(reports, dataset_dir, fulltext_dir):
    """Everything a maintainer could have known: earlier reports + published CVEs."""
    items = []
    for rep in reports:
        text, _ = report_text(rep, fulltext_dir)
        rid = rep.get("h1_report_id") or 0
        items.append(Item(f"#{rid}", rep["submitted_at"], rid, text, "queue"))
    ctx = os.path.join(dataset_dir, "context_reports.json")
    if os.path.exists(ctx):
        with open(ctx, encoding="utf-8") as f:
            for r in json.load(f)["reports"]:
                rid = r["h1_report_id"]
                tp, mp = (os.path.join(fulltext_dir, f"{rid}{ext}") for ext in (".md", ".meta.json"))
                if os.path.exists(tp) and os.path.exists(mp):
                    with open(tp, encoding="utf-8") as ft, open(mp, encoding="utf-8") as fm:
                        items.append(Item(f"#{rid}", json.load(fm)["submitted_at"], rid, ft.read(), "queue"))
                else:
                    print(f"note: background report {rid} not downloaded (run tools/fetch_full_text.py)")
    adv = os.path.join(dataset_dir, "advisories", "curl.json")
    if os.path.exists(adv):
        with open(adv, encoding="utf-8") as f:
            for v in json.load(f):
                cve = (v.get("aliases") or [v["id"]])[0]
                ev = (v.get("affected") or [{}])[0].get("ranges", [{}])[0].get("events", [])
                fixed = [e["fixed"] for e in ev if "fixed" in e]
                items.append(Item(cve, v.get("published", "")[:10], 0,
                                  v.get("summary", "") + "\n" + v.get("details", ""), "advisory",
                                  f"fixed in {fixed[-1]}" if fixed else ""))
    else:
        print("note: no CVE list found (run tools/fetch_advisories.py)")
    return Index(items)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--curl-src", required=True, help="path to a git clone of curl")
    ap.add_argument("--dataset", default="dataset")
    ap.add_argument("--out", default="eval/results.csv", help="latest results (overwritten each run)")
    ap.add_argument("--note", default="", help="what changed since the last run, saved in the history")
    ap.add_argument("--holdout", action="store_true", help="score the held-out set instead of the main set")
    a = ap.parse_args()
    fulltext_dir = os.path.join(a.dataset, "fulltext")
    if a.holdout and a.out == "eval/results.csv":
        a.out = "eval/results_holdout.csv"

    reports = load_reports(a.dataset, a.holdout)
    # The maintainer's earlier inbox: all known reports (main + held-out set).
    # Each report is only ever compared with items dated before it.
    inbox = load_reports(a.dataset) + load_reports(a.dataset, True)
    print("HELD-OUT SET (never used for tuning)" if a.holdout else "Main set", flush=True)
    print("Loading earlier reports and published CVEs...", flush=True)
    index = build_index(inbox, a.dataset, fulltext_dir)

    rows, trees = [], {}
    for n, rep in enumerate(reports, 1):
        print(f"Checking report {n} of {len(reports)}: {rep['id']:16}", end="\r", flush=True)
        text, source = report_text(rep, fulltext_dir)
        day = rep.get("submitted_at")
        if day not in trees:
            trees[day] = SourceTree(a.curl_src, day)
        rid = rep.get("h1_report_id") or 0
        t = triage(text, trees[day], index, day, rid, f"#{rid}")
        rows.append({"id": rep["id"], "label": rep["label"], "triage": t.label, "text": source,
                     "dup_of": ";".join(m.key for m in t.duplicates),
                     "expected_dup": expected_original(rep), "h1": rid,
                     "reasons": " | ".join(t.reasons)})

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=[k for k in rows[0] if k != "h1"], extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    print(" " * 60, end="\r")   # clear the progress line
    _LOG.clear()

    out(f"{'id':16} {'label':10} {'triage':22} reasons")
    for r in rows:
        out(f"{r['id']:16} {r['label']:10} {r['triage']:22} {r['reasons'][:80]}")

    labels = ["likely invalid", "possible duplicate", "possibly out of scope", "needs more info",
              "no red flags"]
    out("\n=== Score ===")
    out(f"{'':12}" + "".join(f"{l:>22}" for l in labels))
    for lab in ["fake", "duplicate", "real"]:
        out(f"{lab:12}" + "".join(f"{sum(1 for r in rows if r['label']==lab and r['triage']==l):>22}" for l in labels))
    out("\n=== Duplicate check ===")
    items = {it.key: it for it in index.items}
    found = total = 0
    for r in rows:
        if not r["expected_dup"]:
            continue
        total += 1
        hit, how = r["expected_dup"] in r["dup_of"].split(";"), ""
        orig, me = items.get(r["expected_dup"]), items.get("#" + str(r["h1"]))
        if not hit and orig and me and (orig.date, orig.order) > (me.date, me.order):
            # HackerOne sometimes keeps the LATER report as the original. A
            # tool only looks back in time, so check the pair from the other side.
            back = index.find(orig.text, orig.date, orig.order, exclude_key=orig.key)
            hit = any(m.key == me.key for m in back)
            how = " (found from the later report)"
        found += hit
        out(f"{r['id']:16} expected {r['expected_dup']:9} found: {r['dup_of'] or '-':24} "
              f"{'OK' if hit else 'MISSED'}{how}")
    out(f"Duplicates pointed to the right original: {found} of {total}")
    wrong = [f"{r['id']}->{r['dup_of']}" for r in rows if r["label"] == "real" and r["dup_of"]]
    out(f"Real reports pointed to a 'duplicate':    {len(wrong)} {wrong if wrong else ''}")

    bad = [r["id"] for r in rows if r["label"] == "real" and r["triage"] == "likely invalid"]
    out(f"\nReal reports marked 'likely invalid': {len(bad)}   <- must be 0 {bad if bad else ''}")
    texts = {r['text'] for r in rows}
    if texts == {"excerpt"}:
        out("\nNote: only report excerpts were used. Run tools/fetch_full_text.py for full texts.")
    out(f"Latest details saved to {a.out}")

    metrics = {
        "fake_total": sum(1 for r in rows if r["label"] == "fake"),
        "fake_flagged": sum(1 for r in rows if r["label"] == "fake" and r["triage"] != "no red flags"),
        "dup_pairs_found": found, "dup_total": total,
        "real_total": sum(1 for r in rows if r["label"] == "real"),
        "real_marked_invalid": len(bad),
        "real_any_flag": sum(1 for r in rows if r["label"] == "real" and r["triage"] != "no red flags"),
        "by_label": {lab: {l: sum(1 for r in rows if r["label"] == lab and r["triage"] == l) for l in labels}
                     for lab in ["fake", "duplicate", "real"]},
    }
    save_run(rows, metrics, "\n".join(_LOG), ("[HOLDOUT] " if a.holdout else "") + a.note, a.holdout)


if __name__ == "__main__":
    main()
