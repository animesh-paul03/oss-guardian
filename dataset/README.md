# OSS Guardian test set

A set of 50 public security reports, each labeled real, fake or duplicate.
It is used to measure whether OSS Guardian's checks get them right.

Rules:
- Use only reports that are already **public and fixed**. Never add a private or unpatched report.
- One JSON file per report, copied from `TEMPLATE.json`.
- The label is a human decision. Write the reason in your own words in `why`.

## Target mix

| Folder       | Count | What goes in it |
|--------------|-------|-----------------|
| `fake/`      | 25    | Reports the maintainers rejected as invalid (hallucinated code, no realistic attack, not a security bug) |
| `real/`      | 20    | Reports that were confirmed and fixed (usually with a CVE or advisory) |
| `duplicate/` | 5     | Reports closed as a duplicate of an earlier one |

## File naming

`<project>-<label>-<number>.json`, for example `curl-fake-001.json`, `curl-real-001.json`, `curl-dup-001.json`.
The `id` field inside the file must match the file name without `.json`.

## Fields

| Field          | Required | What to put |
|----------------|----------|-------------|
| `id`           | yes | Same as the file name |
| `project`      | yes | Project name, e.g. `curl` |
| `repo_url`     | yes | Link to the project's source repository |
| `version`      | yes | Version the report claims is affected (`unknown` if not stated) |
| `report_title` | yes | Title of the report as submitted |
| `report_text`  | yes | Full text of the original report |
| `label`        | yes | `fake`, `real` or `duplicate` |
| `why`          | yes | Your reason for the label, in your own words |
| `rejection_reasons` | for fake | One or more codes from the list below |
| `duplicate_of` | for duplicate | `id` or link of the original report |
| `cve`          | for real | CVE ID if one was assigned |
| `has_poc`      | yes | `true` if the report includes a proof of concept |
| `poc_reproduced` | yes | `true`, `false` or `unknown`, based on the maintainers' replies |
| `ai_suspected` | yes | `true`, `false` or `unknown`; only `true` if the maintainers or reporter said so |
| `source_url`   | yes | Public link to the report |
| `maintainer_reply_summary` | yes | 1-2 sentences summarizing how the maintainers responded |
| `labeled_by`   | yes | Your name |
| `labeled_on`   | yes | Date, `YYYY-MM-DD` |

## Rejection reason codes (for fake reports)

Use all that apply. These come from the OpenSSF AI-Slop guide draft and its comments.

| Code | Meaning |
|------|---------|
| `code_not_found` | Named function, file or code path does not exist |
| `wrong_version` | Version not affected, or only unreleased code |
| `already_fixed` | Issue already fixed or already public |
| `by_design` | Attacker already has that capability (e.g. can already run code) |
| `not_reachable` | Untrusted attacker cannot actually reach the code |
| `value_not_used` | Attacker-controlled value is not used in any security decision |
| `guarded_elsewhere` | Check exists in another layer (caller, filter, config) |
| `out_of_scope` | Excluded by the project's SECURITY.md or threat model |
| `no_poc` | No working proof of concept, or it did not reproduce |
| `regular_bug` | Real bug, but not a security issue |
| `overstated_impact` | Impact or severity greatly exaggerated |

## Labeling checklist

For each report, answer in order:

1. Does the code it names exist in the version it names?
2. Can an attacker who does not already have that access actually reach it?
3. Does the attacker's input actually change a security decision?
4. Is the protection just somewhere else (a check one layer up)?
5. Is it in a released version?
6. Did the maintainers reproduce it?
7. Has it been reported or fixed before?

## Sources

- **Fake:** curl's list of AI-slop reports: https://gist.github.com/bagder/07f7581f6e3d78ef37dfbfc81fd1d1cd
- **Real:** curl vulnerability list: https://curl.se/docs/security.html, and GitHub Security Advisories: https://github.com/advisories
- **Duplicate:** public HackerOne reports closed as "Duplicate"

## Progress

| Label     | Target | Done | Reviewed by Animesh |
|-----------|--------|------|---------------------|
| fake      | 25     | 25   | 25                  |
| real      | 20     | 20   | 20                  |
| duplicate | 5      | 5    | 5                   |

All 50 files were drafted by Claude and signed off by Animesh on 2026-12-10.

## Notes on the first 50 (all curl, from HackerOne)

- `report_text` holds only the start of each report (`report_text_truncated: true`); the full text is at `source_url`.
- `has_poc` / `poc_reproduced` / `ai_suspected` may be `"unknown"` when the public page doesn't say.
- Extra fields: `h1_report_id`, `h1_status`, `submitted_at` (all files); `severity`, `cwe`, `advisory_url` (real); `related_cve` (duplicate).
- Claude re-checked all 50 against the live HackerOne records on 2026-12-10: statuses, dates, CVEs and duplicate links all match. Borderline cases worth a human look: fake-008, fake-019, dup-004.
- Useful pairs: curl-fake-007 claims to bypass the fix for curl-real-004; curl-fake-025 repeats the code location in curl-fake-003; curl-dup-001 duplicates curl-real-016; curl-dup-004 duplicates a rejected slop report.
- 4 of the 20 real reports were found with AI help (real-013, 018, 019, 020): AI-assisted does not mean fake.
