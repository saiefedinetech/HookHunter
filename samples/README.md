# Real phishing samples

`manifest.json` lists ten real samples, and `reports` holds the JSON and PDF analysis of each.

- **1 to 5** are links from [PhishTank](https://phishtank.org), listed there as "VALID PHISH" and "ONLINE" on 27 December 2026. The PhishTank result in these reports was read from the site's public listing, not from its API. It decides most of these verdicts: see the "Offline score" column in [RESULTS.md](RESULTS.md) for the score without it.
- **6 to 10** are emails from [phishing_pot](https://github.com/rf-peixoto/phishing_pot) by rf-peixoto, a collection of phishing caught in honeypots, under CC BY-NC 4.0. Their verdicts use offline rules only. The original emails are not copied here. The reports quote short extracts, under the same non-commercial licence.

VirusTotal, URLScan.io and MalwareBazaar were not queried for these ten reports.

Samples 7, 9 and 10 only reach Suspicious. They are kept as they are, to show the limits of the offline rules. Version 1.0 rated sample 9, a French "Amazon Prime" email, as Low risk.

## Run them again

```bash
git clone --depth 1 https://github.com/rf-peixoto/phishing_pot
python scripts/run_samples.py --corpus phishing_pot/email --live
```

`--live` queries every service that has a key.

## Add samples from MalwareBazaar

```bash
pip install pyzipper
ABUSECH_AUTH_KEY=your-key python scripts/malwarebazaar.py --limit 5
```

The script keeps the samples in memory and saves only the reports.

Never open the links in these reports.
