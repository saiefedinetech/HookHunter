#!/usr/bin/env python3
"""Analyse the real samples listed in samples/manifest.json and write JSON and PDF reports.

    python scripts/run_samples.py --corpus DIR          emails from the phishing_pot corpus plus PhishTank links
    python scripts/run_samples.py --corpus DIR --live   the same, with live lookups (uses your API keys)
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from hookhunter import intel  # noqa: E402
from hookhunter.analyzer import analyze_email, analyze_url  # noqa: E402
from hookhunter.report import build_pdf  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", type=Path, required=True, help="folder that holds sample-N.eml files")
    ap.add_argument("--live", action="store_true")
    args = ap.parse_args()
    out = ROOT / "samples" / "reports"
    out.mkdir(parents=True, exist_ok=True)
    table = ["| # | Sample | Offline score | Verdict | Confidence | Report |", "|---|---|---|---|---|---|"]
    for n, item in enumerate(json.loads((ROOT / "samples" / "manifest.json").read_text("utf-8")), 1):
        if item["type"] == "phishtank":
            page = f"https://phishtank.org/phish_detail.php?phish_id={item['phish_id']}"
            known = intel._result("phishtank", item["url"], "malicious", f"Verified phish #{item['phish_id']}", page)
            results = intel.lookup([item["url"]], [])[0] if args.live else [known]
            result = analyze_url(item["url"], results=results)
            text = f"PhishTank #{item['phish_id']}, submitted {item['submitted']}, listed as a valid phish on {item['checked']}"
            if not args.live:
                for s in result["intel_summary"]:
                    if s["status"] == "skipped" and s["service"] in ("virustotal", "urlscan"):
                        s["summary"] = "Not checked for this sample"
        else:
            raw = (args.corpus / item["file"]).read_bytes()
            if hashlib.sha256(raw.lstrip(b"\xef\xbb\xbf\r\n")).hexdigest() != item["sha256"]:
                sys.exit(f"{item['file']} does not match the manifest")
            result = analyze_email(raw, item["file"], online=args.live)
            page = f"https://github.com/rf-peixoto/phishing_pot/blob/main/email/{item['file']}"
            text = f"Real phishing email from the phishing_pot corpus ({item['file']})"
            if not args.live:
                for s in result["intel_summary"]:
                    if s["summary"] == "Lookups turned off":
                        s["summary"] = "Not checked for this sample"
        # Stable id, so links to a sample keep working after a new run.
        result["id"] = hashlib.md5(page.encode(), usedforsecurity=False).hexdigest()
        result["source"] = {"text": text, "link": page}
        stem = f"{n:02d}-{item['slug']}"
        (out / f"{stem}.json").write_text(json.dumps(result, indent=1, ensure_ascii=False), "utf-8")
        (out / f"{stem}.pdf").write_bytes(build_pdf(result))
        table.append(f"| {n} | {text} | {result['heuristic_score'] * 100:.0f}% | {result['verdict']} | {result['confidence']}% | [PDF](reports/{stem}.pdf) |")
        print(f"{n:2} {result['verdict']:10} {result['confidence']:5}%  offline {result['heuristic_score']:.2f}  {item['slug']}")
    (ROOT / "samples" / "RESULTS.md").write_text("# Results\n\n" + "\n".join(table) + "\n", "utf-8")


if __name__ == "__main__":
    main()
