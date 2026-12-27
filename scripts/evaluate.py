#!/usr/bin/env python3
"""Measure offline verdicts on folders of real mail.

    python scripts/evaluate.py --phish DIR --ham DIR [--ham DIR]
"""
import argparse
import collections
import random
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hookhunter.analyzer import analyze_email  # noqa: E402


def run(path):
    try:
        r = analyze_email(Path(path).read_bytes(), Path(path).name, online=False)
        return path, r["verdict"], r["score"], [f"{f['weight']} {f['message']}" for f in r["findings"][:5]]
    except Exception as exc:
        return path, f"ERROR {type(exc).__name__}: {exc}"[:90], 0, []


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--phish", action="append", default=[])
    ap.add_argument("--ham", action="append", default=[])
    ap.add_argument("--show", type=int, default=0, help="print this many mistakes per group")
    args = ap.parse_args()
    with ProcessPoolExecutor() as pool:
        for label, folders in (("phishing", args.phish), ("legitimate", args.ham)):
            files = [str(p) for d in folders for p in sorted(Path(d).iterdir()) if p.suffix in (".eml", ".txt")]
            if not files:
                continue
            results = list(pool.map(run, files, chunksize=20))
            counts = collections.Counter(r[1] for r in results)
            print(f"{label}: {len(files)} messages")
            for verdict, n in counts.most_common():
                print(f"  {verdict:12} {n:5}  {100 * n / len(files):5.1f}%")
            wrong = [r for r in results if (r[1] == "Low risk") == (label == "phishing") or r[1].startswith("ERROR")]
            random.Random(0).shuffle(wrong)
            for path, verdict, score, notes in wrong[:args.show]:
                print("   ", Path(path).name[:14], verdict, score, notes)


if __name__ == "__main__":
    main()
