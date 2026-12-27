"""Command line: python -m hookhunter message.eml [--pdf report.pdf] [--json report.json] [--offline]"""
import argparse
import json
from pathlib import Path

from .analyzer import analyze_email, analyze_url


def main():
    ap = argparse.ArgumentParser(prog="hookhunter", description="Analyse an .eml file or a URL.")
    ap.add_argument("target", help="path to an .eml file, or a URL")
    ap.add_argument("--pdf", help="write a PDF report here")
    ap.add_argument("--json", help="write the full result here")
    ap.add_argument("--offline", action="store_true", help="skip threat intelligence lookups")
    args = ap.parse_args()
    path = Path(args.target)
    if path.is_file():
        result = analyze_email(path.read_bytes(), path.name, not args.offline)
    else:
        result = analyze_url(args.target, not args.offline)
    print(f"{result['verdict']} ({result['confidence']}%)  {result['name']}")
    for item in result["findings"]:
        print(f"  {item['weight']:<5} {item['category']}: {item['message']}")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2, ensure_ascii=False), "utf-8")
    if args.pdf:
        from .report import build_pdf
        Path(args.pdf).write_bytes(build_pdf(result))


if __name__ == "__main__":
    main()
