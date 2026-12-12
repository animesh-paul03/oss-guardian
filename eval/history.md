# OSS Guardian evaluation history

One line per evaluation run, oldest first. The test set is 50 labeled curl
reports (25 fake, 20 real, 5 duplicate). The rule that matters most: no real
report may ever be marked "likely invalid".

## Earlier milestones (reconstructed from the development notes)

These runs happened before run history was saved, so they have no run folder.
"Fakes flagged" means any label other than "no red flags".

| Date | Step | Change | Fakes flagged | Duplicate pairs found | Real marked invalid | Real with any flag |
|---|---|---|---|---|---|---|
| 2026-12-10 | 0 | Test set: 50 public curl reports labeled (25 fake, 20 real, 5 duplicate) | - | - | - | - |
| 2026-12-10 | 1 | Claim check v1: do the files/functions a report names exist in curl on that date? Report excerpts only | 1 of 25 | - | 0 of 20 | 0 of 20 |
| 2026-12-10 | 2 | Same check on full report texts | 9 of 25 | - | **1 of 20 (real-002) - FAIL** | 1 of 20 |
| 2026-12-10 | 3 | Fix: ignore the reporter's own PoC code, system headers and other libraries' names | 2 of 25 | - | 0 of 20 | 0 of 20 |
| 2026-12-10 | 4 | Add completeness check (never decisive) and scope check from curl's security policy | 10 of 25 | - | 0 of 20 | 1 of 20 (real-013) |
| 2026-12-10 | 5 | Fix: debug rule only on CURLDEBUG/CURL_MEMDEBUG; env-var rule needs a named variable | 9 of 25 | - | 0 of 20 | 0 of 20 |
| 2026-12-11 | 6 | Add duplicate / already-fixed check (earlier reports + curl's 258 published CVEs) | 11 of 25 | 3 of 5 | 0 of 20 | 2 of 20 (real-015, real-016) |
| 2026-12-11 | 7 | Fix: ignore public API names, count only internal functions; score duplicate pairs in both directions | 11 of 25 | 5 of 5 | 0 of 20 | 0 of 20 |

## Saved runs

Each run below has its full printout and results in eval/runs/<run>/.

| Date | Run | Code | Change | Fakes flagged | Duplicate pairs found | Real marked invalid | Real with any flag |
|---|---|---|---|---|---|---|---|
| 2026-12-11 23:38:27 | [2026-12-11_233827](runs/2026-12-11_233827/summary.txt) | 96d1aee + uncommitted changes | Duplicate check: count internal names only | 11 of 25 | 5 of 5 | 0 of 20 | 0 of 20 |
| 2026-12-11 23:41:05 | [2026-12-11_234105](runs/2026-12-11_234105/summary.txt) | 96d1aee + uncommitted changes | Run history added | 11 of 25 | 5 of 5 | 0 of 20 | 0 of 20 |
| 2026-12-12 00:44:15 | [2026-12-12_004415_holdout](runs/2026-12-12_004415_holdout/summary.txt) | 048c66b + uncommitted changes | [HOLDOUT] First held-out test: no tuning | 7 of 10 | 2 of 3 | 0 of 7 | 1 of 7 |
| 2026-12-12 00:47:05 | [2026-12-12_004705](runs/2026-12-12_004705/summary.txt) | 048c66b + uncommitted changes | Dedup fix: report-vs-report text-only matches need score 0.70 | 10 of 25 | 5 of 5 | 0 of 20 | 0 of 20 |
| 2026-12-12 00:47:13 | [2026-12-12_004713_holdout](runs/2026-12-12_004713_holdout/summary.txt) | 048c66b + uncommitted changes | [HOLDOUT] Re-run after dedup fix (set is now SEEN, not an honest test) | 6 of 10 | 2 of 3 | 0 of 7 | 0 of 7 |
