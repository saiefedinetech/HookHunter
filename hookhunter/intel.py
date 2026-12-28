"""Threat intelligence lookups. Files are looked up by hash only and never uploaded."""
import base64
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import requests

from . import config

LABELS = {"virustotal": "VirusTotal", "urlscan": "URLScan.io", "phishtank": "PhishTank", "malwarebazaar": "MalwareBazaar"}
# How much each status adds to the verdict.
WEIGHTS = {"malicious": 0.95, "suspicious": 0.45}
# Anyone can report or tag a link, so an unconfirmed report is not enough for a Suspicious verdict by itself.
REPORTED = 0.3
_RANK = ["malicious", "suspicious", "clean", "not_found", "error", "skipped"]


def _result(service, target, status, summary, link="", **extra):
    return {**extra, "service": service, "label": LABELS[service], "target": target, "status": status, "summary": summary, "link": link}


def _get(url, **kw):
    kw.setdefault("timeout", config.LOOKUP_TIMEOUT)
    headers = {"User-Agent": f"phishtank/{config.PHISHTANK_USER}", **kw.pop("headers", {})}
    return requests.request(kw.pop("method", "GET"), url, headers=headers, **kw)


def _vt(path, target, gui):
    response = _get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": config.VT_API_KEY})
    if response.status_code == 404:
        return _result("virustotal", target, "not_found", "Not found")
    if response.status_code == 429:
        return _result("virustotal", target, "error", "Request limit reached")
    response.raise_for_status()
    stats = response.json()["data"]["attributes"]["last_analysis_stats"]
    bad = stats.get("malicious", 0)
    total = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
    status = "malicious" if bad >= 3 else "suspicious" if bad or stats.get("suspicious", 0) >= 2 else "clean"
    return _result("virustotal", target, status, f"Malicious: {bad}/{total}", gui)


def virustotal_url(url):
    ident = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    return _vt(f"urls/{ident}", url, "https://www.virustotal.com/gui/search/" + ident)


def virustotal_file(sha256):
    return _vt(f"files/{sha256}", sha256, f"https://www.virustotal.com/gui/file/{sha256}")


def urlscan(url):
    """Finds an existing public scan. Nothing is submitted, because submissions can expose private links."""
    headers = {"api-key": config.URLSCAN_API_KEY} if config.URLSCAN_API_KEY else {}
    quoted = url.replace("\\", "\\\\").replace('"', '\\"')
    slow = max(config.LOOKUP_TIMEOUT, 20)  # searches often take 10 seconds
    response = _get("https://urlscan.io/api/v1/search/", headers=headers, timeout=slow,
                    params={"q": f'page.url:"{quoted}" OR task.url:"{quoted}"', "size": 1})
    if response.status_code == 429:
        return _result("urlscan", url, "error", "Request limit reached")
    response.raise_for_status()
    hits = response.json().get("results") or []
    if not hits:
        return _result("urlscan", url, "not_found", "No existing scan")
    scan_id = hits[0].get("_id") or hits[0]["task"]["uuid"]
    page = f"https://urlscan.io/result/{scan_id}/"
    response = _get(f"https://urlscan.io/api/v1/result/{scan_id}/", headers=headers, timeout=slow) if headers else None
    if response is None or response.status_code != 200:
        # The verdict needs an API key. The tags set by the person who submitted the scan are public.
        tags = {str(t).lower() for t in (hits[0].get("task") or {}).get("tags") or []}
        if tags & {"phishing", "malicious", "malware", "scam"}:
            return _result("urlscan", url, "suspicious", "Suspicious: tagged as phishing or malware", page, weight=REPORTED)
        return _result("urlscan", url, "error", "Scan found, but its verdict needs an API key", page)
    overall = (response.json().get("verdicts") or {}).get("overall") or {}
    status = "malicious" if overall.get("malicious") else "suspicious" if (overall.get("score") or 0) > 0 else "clean"
    text = {"malicious": "Malicious", "suspicious": "Suspicious", "clean": "No threat found"}[status]
    return _result("urlscan", url, status, text, page)


def phishtank(url):
    data = {"url": url, "format": "json"}
    if config.PHISHTANK_APP_KEY:
        data["app_key"] = config.PHISHTANK_APP_KEY
    response = _get("https://checkurl.phishtank.com/checkurl/", method="POST", data=data)
    if response.status_code in (403, 509):
        return _result("phishtank", url, "error", "Request limit reached or access refused")
    response.raise_for_status()
    result = response.json().get("results") or {}
    yes = (True, "y", "true", "yes")
    if not result.get("in_database"):
        return _result("phishtank", url, "not_found", "Not found")
    link = result.get("phish_detail_page", "")
    if result.get("verified") in yes and result.get("valid") in yes:
        return _result("phishtank", url, "malicious", f"Verified phish #{result.get('phish_id')}", link)
    if result.get("verified") in yes:
        return _result("phishtank", url, "clean", "Reviewed: not a phish", link)
    return _result("phishtank", url, "suspicious", "Reported, not yet verified", link, weight=REPORTED)


def malwarebazaar(sha256):
    response = _get("https://mb-api.abuse.ch/api/v1/", method="POST", headers={"Auth-Key": config.ABUSECH_AUTH_KEY},
                    data={"query": "get_info", "hash": sha256})
    response.raise_for_status()
    body = response.json()
    if body.get("query_status") == "ok":
        name = (body.get("data") or [{}])[0].get("signature") or "known malware sample"
        return _result("malwarebazaar", sha256, "malicious", f"Known sample: {name}", f"https://bazaar.abuse.ch/sample/{sha256}/")
    if body.get("query_status") in ("hash_not_found", "no_results"):
        return _result("malwarebazaar", sha256, "not_found", "Not found")
    return _result("malwarebazaar", sha256, "error", f"Lookup refused ({body.get('query_status', 'unknown')})")


def _registered(domain):
    """Registration date of a domain from the public RDAP registry, or None. Some country endings have no RDAP."""
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z0-9-]+", domain):
        return None
    try:
        response = _get(f"https://rdap.org/domain/{domain}", headers={"Accept": "application/rdap+json"})
        if response.status_code != 200:
            return None
        date = next(e["eventDate"] for e in response.json().get("events", []) if e.get("eventAction") == "registration")
        return datetime.strptime(date[:10], "%Y-%m-%d").date()
    except (requests.RequestException, StopIteration, KeyError, ValueError, TypeError, AttributeError):
        return None


def domain_dates(domains):
    """Registration dates for up to four domains, as {domain: date}."""
    domains = list(dict.fromkeys(d for d in domains if d))[:4]
    if not domains:
        return {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        return {d: when for d, when in zip(domains, pool.map(_registered, domains)) if when}


def _safe(job):
    service, func, target = job
    try:
        return func(target)
    except requests.Timeout:
        return _result(service, target, "error", "Timed out")
    except (requests.RequestException, KeyError, ValueError, TypeError, AttributeError):
        return _result(service, target, "error", "Service unavailable")


def lookup(urls, files, enabled=True):
    """Query every configured service. `urls` must be sorted with the most suspicious first."""
    jobs, notes = [], {}
    urls, files = urls[:config.MAX_URL_LOOKUPS], files[:config.MAX_FILE_LOOKUPS]
    if enabled:
        if config.VT_API_KEY:
            vt = [("virustotal", virustotal_file, f) for f in files] + [("virustotal", virustotal_url, u) for u in urls]
            jobs += vt[:config.MAX_VT_LOOKUPS]
        else:
            notes["virustotal"] = "API key not configured"
        jobs += [("urlscan", urlscan, u) for u in urls] + [("phishtank", phishtank, u) for u in urls]
        if config.ABUSECH_AUTH_KEY:
            jobs += [("malwarebazaar", malwarebazaar, f) for f in files]
        else:
            notes["malwarebazaar"] = "API key not configured"
    else:
        notes = {k: "Lookups turned off" for k in LABELS}
    results = []
    if jobs:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_safe, jobs))
    return results, notes


def summarise(results, notes, has_urls, has_files):
    """One line per service: its most serious result."""
    out = []
    for service, label in LABELS.items():
        mine = sorted((r for r in results if r["service"] == service), key=lambda r: _RANK.index(r["status"]))
        if mine:
            out.append({k: mine[0][k] for k in ("service", "label", "status", "summary", "link")})
            continue
        needs_file = service == "malwarebazaar"
        nothing = not has_files if needs_file else not has_urls and not (service == "virustotal" and has_files)
        why = ("No attachment to check" if needs_file else "Nothing to check") if nothing else notes.get(service, "Not checked")
        out.append({"service": service, "label": label, "status": "skipped", "summary": why, "link": ""})
    return out
