# Live test, 28 December 2026

Three cases on the live app, https://hookhunter.onrender.com, version 1.2.1, with threat intelligence lookups on.

[Watch the video](hookhunter-live-test.mp4) (64 seconds, no sound)

| # | Input | Expected | Result | Main reasons |
|---|---|---|---|---|
| 1 | Real phishing email that claims to be Coinbase ([phishing_pot](https://github.com/rf-peixoto/phishing_pot), sample-11020) | Phishing | Phishing, 91.3% | Sender name written with look-alike letters; the address belongs to another domain |
| 2 | Link reported to PhishTank the same day, #9581619 | Phishing | Phishing, 99.9% | Verified phish on PhishTank; flagged by 4 of 93 engines on VirusTotal; domain registered 44 days earlier |
| 3 | https://www.wikipedia.org/ | Low risk | Low risk | One unverified PhishTank report, not enough by itself |

## What the test showed

- **Email authentication is not enough.** Email 1 passes SPF, DKIM and DMARC, and none of the four services knew it. The offline rules caught it.
- **New links need more than one source.** In a first run a few minutes earlier, VirusTotal showed 0 of 93 for link 2. HookHunter already rated it Phishing, 97.7%, from PhishTank and the domain age.
- **The test exposed a false alarm.** Version 1.2.0 rated Wikipedia Suspicious, 45%, because of one unverified PhishTank report. Anyone can file such a report, so version 1.2.1 gives it less weight. All three cases were then run again on 1.2.1.

Three cases show how the app behaves. They do not measure its accuracy: for that, see the 700-email test in the [README](../README.md#accuracy).

The video was recorded on a local copy with the same code, replaying the lookup results that the live app returned. The confidence is a rule-based score, not a probability.
