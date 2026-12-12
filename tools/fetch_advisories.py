"""Download curl's list of published security advisories (CVEs).

Saves https://curl.se/docs/vuln.json to dataset/advisories/curl.json.
It is public data in the OSV format; run again any time to refresh:

    py tools\\fetch_advisories.py
"""
import json
import os
import urllib.request

URL = "https://curl.se/docs/vuln.json"
OUT = os.path.join("dataset", "advisories", "curl.json")


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    req = urllib.request.Request(URL, headers={"User-Agent": "oss-guardian-research"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    print(f"saved {len(data)} advisories to {OUT}")


if __name__ == "__main__":
    main()
