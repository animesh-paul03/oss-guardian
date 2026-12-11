"""Download the full public text of each report in the dataset.

The JSON files only hold the first lines of each report. This saves the full
text of every *publicly disclosed* HackerOne report to dataset/fulltext/.
Run it once from the repo root:

    python tools/fetch_full_text.py

It waits between requests to be polite to HackerOne, and skips files that
are already downloaded, so it is safe to run again.
"""
import glob
import json
import os
import time
import urllib.request

DATASET = "dataset"
OUT = os.path.join(DATASET, "fulltext")
DELAY = 3  # seconds between requests


def main():
    os.makedirs(OUT, exist_ok=True)
    ids = []
    for p in sorted(glob.glob(os.path.join(DATASET, "*", "*.json"))):
        with open(p, encoding="utf-8") as f:
            rid = json.load(f).get("h1_report_id")
        if rid:
            ids.append(rid)
    for i, rid in enumerate(ids, 1):
        dest = os.path.join(OUT, f"{rid}.md")
        if os.path.exists(dest):
            print(f"[{i}/{len(ids)}] {rid} already saved")
            continue
        req = urllib.request.Request(f"https://hackerone.com/reports/{rid}.json",
                                     headers={"Accept": "application/json",
                                              "User-Agent": "oss-guardian-research"})
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    data = json.load(resp)
                break
            except Exception as e:  # rate limit or network hiccup: wait and retry
                print(f"[{i}/{len(ids)}] {rid} attempt {attempt + 1} failed: {e}")
                time.sleep(15)
        else:
            continue
        if not data.get("public"):
            print(f"[{i}/{len(ids)}] {rid} is not public, skipped")
            continue
        with open(dest, "w", encoding="utf-8") as f:
            f.write("# " + data.get("title", "") + "\n\n" + (data.get("vulnerability_information") or ""))
        print(f"[{i}/{len(ids)}] {rid} saved")
        time.sleep(DELAY)


if __name__ == "__main__":
    main()
