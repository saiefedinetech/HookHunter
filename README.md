# HookHunter

Open source phishing analysis platform, built with Python and Flask.

HookHunter helps analysts decide quickly whether an email or a link is phishing. It reads the message, checks its authentication, links and attachments, compares them with threat intelligence, and explains its verdict in a report ready to share.

**Live app:** https://hookhunter.onrender.com (free hosting, so the first visit can take about a minute)

Created by **Saiefedine Nefzi**: [LinkedIn](https://www.linkedin.com/in/saiefedine-nefzi-4678a1413/) · [GitHub](https://github.com/saiefedinetech)

![HookHunter](docs/banner.png)

Upload an `.eml` file or paste a link. HookHunter:

- extracts the headers and the SPF, DKIM and DMARC results
- finds the URLs, including links inside PDF and HTML attachments and in QR codes
- checks how recently the domains were registered
- inspects the attachments and generates MD5, SHA1 and SHA256 hashes
- queries VirusTotal, URLScan.io, PhishTank and MalwareBazaar
- recognises pressure and scam wording in 11 languages, and imitations of more than 100 banks, delivery companies and online services worldwide
- gives a verdict, lists the reasons behind it, and generates a PDF report

[![Live test, click to watch the video](docs/demo.gif)](docs/hookhunter-live-test.mp4)

[Watch the 64-second test video](docs/hookhunter-live-test.mp4) or read the [test report](docs/live-test.md).

![Analysis result](docs/result.png)

## Run it locally

Python 3.11 or later.

```bash
pip install -r requirements.txt
python app.py            # http://127.0.0.1:5000
```

Command line:

```bash
python -m hookhunter message.eml --pdf report.pdf
python -m hookhunter https://example.com/login --offline
```

Tests: `pip install pytest && python -m pytest`

## API keys

All are optional and set as environment variables. Without a key, the service shows "API key not configured" and does not affect the verdict.

| Variable | Service | Where to get it |
|---|---|---|
| `VT_API_KEY` | VirusTotal | Your VirusTotal profile, under API key |
| `ABUSECH_AUTH_KEY` | MalwareBazaar | https://auth.abuse.ch |
| `URLSCAN_API_KEY` | URLScan.io | Settings & API. Without a key, only the public tags of existing scans are used, not the verdict |
| `PHISHTANK_APP_KEY` | PhishTank | Lookups work without a key, at a lower limit |
| `SECRET_KEY` | Session cookies | Any long random value. Render generates it |
| `GITHUB_URL`, `LINKEDIN_URL`, `AUTHOR_NAME` | Links in the interface | Change them if you publish a fork |

## Deploy on Render

1. Push this repository to GitHub.
2. In Render, choose **New**, then **Blueprint**, and select the repository. Render reads `render.yaml`.
3. Enter the API keys you have. Leave the others empty.

On Render's free plan the service sleeps after 15 minutes without traffic, and its files are erased each time. User history is therefore temporary. The 10 reference analyses are part of the repository and always remain.

## Ten real phishing analyses

[samples/RESULTS.md](samples/RESULTS.md) lists them, with the PDF reports in [samples/reports](samples/reports). [samples/README.md](samples/README.md) explains where they come from and what was checked.

## Accuracy

Offline rules only, without any threat intelligence:

| Messages the rules were not tuned on | Flagged Phishing | Flagged Suspicious | Low risk |
|---|---|---|---|
| 700 phishing emails, random sample of [phishing_pot](https://github.com/rf-peixoto/phishing_pot) | 55.7% | 30.6% | 13.7% |
| 2,500 legitimate emails, SpamAssassin `easy_ham` | 0.1% | 1.8% | 98.1% |

Domain age is not part of this test, because it needs the network. Languages that are rare in the test set, such as Arabic, Turkish and Russian, have only been checked on written examples. The phishing set also includes ordinary spam. The legitimate set dates from 2002, so expect a different false positive rate on modern mail, especially newsletters. Reproduce the test with `scripts/evaluate.py`.

## Languages and brands

The interface and the code are in English. The words that phishing emails use in other languages are data, in `hookhunter/data/phrases.json`. Brands and their real domains are in `hookhunter/data/brands.json`. Add a line to either file to extend the detection.

## How the verdict works

Each warning sign has a weight. The weights combine as `1 - (1 - w1)(1 - w2)...`. From 70% the verdict is Phishing, from 40% Suspicious, otherwise Low risk. The confidence is this rule-based score, not a measured probability.

- A pass for SPF, DKIM or DMARC never lowers the score, because many phishing emails pass all three.
- The SPF, DKIM and DMARC results are read from the header added by the receiving server. They are not recomputed.
- Domain age comes from the public registry (RDAP). Some country endings do not offer it, and then it is left out.
- "Not checked" and "Unavailable" never count as safe.

## Security and privacy

- Links are never opened and attachments are never run. Files are looked up by hash and never uploaded.
- With lookups on, URLs are sent to the services above and domain names to the RDAP registry. Untick the box for private links.
- The email is not stored. The analysis is, and anyone with its random address can open it.
- Uploads are limited in size and number, and email content is escaped under a strict Content Security Policy.

## Licence

Code: MIT. Inter and DejaVu fonts: their own free licences. Reports based on phishing_pot: see [samples/README.md](samples/README.md).
