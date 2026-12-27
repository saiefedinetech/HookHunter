"""URL extraction and offline URL checks. HookHunter never opens the URLs it analyses."""
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import tldextract
from bs4 import BeautifulSoup

from .textutil import defang, has_disguise, skeleton

BRANDS = json.loads((Path(__file__).parent / "data" / "brands.json").read_text())
# Uses the public suffix list shipped with the package, so no network call is made.
_PLAIN = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
_PRIVATE = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "rebrand.ly",
              "shorturl.at", "t.ly", "s.id", "tiny.cc", "buff.ly", "lnkd.in", "v.gd", "qrco.de", "l.ead.me"}
RISKY_TLDS = {"click", "sbs", "cfd", "top", "xyz", "icu", "cyou", "buzz", "rest", "zip", "mov", "tk", "ml", "ga", "cf",
              "gq", "lat", "bond", "monster", "quest", "shop", "live", "site", "online", "website", "space", "fun",
              "store", "beauty", "lol", "pw", "win", "work", "support", "vip", "ink", "hair", "skin", "makeup", "autos", "boats", "homes", "mom", "cam", "bar", "su", "cc", "help"}
FREE_HOSTS = ("web.core.windows.net", "cloudfunctions.net", "workers.dev", "pages.dev", "page.link", "storage.googleapis.com", "r2.dev",
              "firebaseapp.com", "web.app", "netlify.app", "vercel.app", "github.io", "herokuapp.com", "bubbleapps.io", "weebly.com",
              "wixsite.com", "glitch.me", "blogspot.com", "ipfs.io", "duckdns.org", "ddns.net", "translate.goog")
LURE_WORDS = re.compile(r"(?<![a-z])(login|log-in|signin|sign-in|verif\w*|secure|account|update|confirm\w*|password|wallet|"
                        r"unlock|billing|invoice|payment|credito?|prestamos?|banca|bank|cliente|webscr|recover\w*)(?![a-z])")
_URL = re.compile(r"https?://[^\s<>\"'\]\[(){}|\\^`]+", re.I)


def registered_domain(host):
    return (_PLAIN(host or "").top_domain_under_public_suffix or host or "").lower()


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def unwrap(url):
    """Return the real target of a known link-protection or redirect wrapper."""
    for _ in range(3):
        try:
            parts = urlsplit(url)
        except ValueError:
            return url
        host, query = (parts.hostname or "").lower(), parse_qs(parts.query)
        target = None
        if host.endswith("safelinks.protection.outlook.com"):
            target = query.get("url", [None])[0]
        elif re.fullmatch(r"(www\.)?google\.[a-z.]+", host) and parts.path == "/url":
            target = (query.get("q") or query.get("url") or [None])[0]
        if not target or not target.lower().startswith("http"):
            return url
        url = unquote(target) if "%3a" in target.lower() else target
    return url


def extract(html, text, limit=200):
    """Find links in the message. Returns [{url, text}] in order, without duplicates."""
    found = {}

    def add(url, label=""):
        url = unwrap((url or "").strip().rstrip(".,;:!?"))
        if re.match(r"https?://", url, re.I) and host_of(url) and len(found) < limit:
            if url not in found or (label and not found[url]):
                found[url] = label

    if html:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all(["a", "area"], href=True):
            add(tag["href"], tag.get_text(" ", strip=True)[:200])
        for tag in soup.find_all("form", action=True):
            add(tag["action"], "[form target]")
        for tag in soup.find_all("meta", content=True):
            match = re.search(r"url\s*=\s*['\"]?(https?://[^'\";\s]+)", tag["content"], re.I)
            if match and str(tag.get("http-equiv", "")).lower() == "refresh":
                add(match.group(1), "[automatic redirect]")
        for tag in soup(["style", "script"]):
            tag.decompose()
        text = (text or "") + "\n" + soup.get_text(" ")
    for match in _URL.finditer(text or ""):
        add(match.group(0))
    return [{"url": u, "text": t} for u, t in found.items()]


def brand_in(text):
    """Brand named in text, seen through look-alike characters, or None."""
    # A capital I often stands in for a small l, as in “Iedger”.
    text = skeleton(text) + " " + skeleton((text or "").replace("I", "l"))
    words = set(re.findall(r"[a-z0-9]+", text))
    joined = re.sub(r"[^a-z0-9]", "", text)
    for brand in BRANDS:
        if brand in words or (len(brand) >= 7 and brand in joined):
            return brand
    return next((v for k, v in _ARABIC.items() if k in text), None)


# Names written in Arabic, after skeleton() has removed the hamzas.
_ARABIC = {skeleton(k): v for k, v in {"البريد التونسي": "laposte", "أوريدو": "ooredoo", "اتصالات تونس": "tunisietelecom",
                                       "التجاري بنك": "attijari", "بنك الأمان": "amenbank", "بنك الزيتونة": "banquezitouna",
                                       "أمازون": "amazon", "نتفليكس": "netflix", "باي بال": "paypal"}.items()}


def owns(brand, host):
    return registered_domain(host) in BRANDS[brand]


def check(url, label=""):
    """Offline checks for one URL. Each finding is (weight, message)."""
    findings = []
    host = host_of(url)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return {"url": url, "defanged": defang(url), "host": host, "domain": host, "text": label, "score": 0.5,
                "status": "suspicious", "findings": [{"weight": 0.5, "message": "The address is malformed"}]}
    domain = registered_domain(host)
    split = _PRIVATE(host)

    try:
        ipaddress.ip_address(host)
        findings.append((0.55, "Uses a raw IP address instead of a domain name"))
        is_ip = True
    except ValueError:
        is_ip = False
    if "@" in parts.netloc:
        findings.append((0.6, "Hides the real host behind an @ sign"))
    if "xn--" in host or not host.isascii():
        try:
            shown = host.encode("ascii").decode("idna") if host.isascii() else host
        except UnicodeError:
            shown = host
        if has_disguise(shown) or skeleton(shown) != shown:
            findings.append((0.6, f"Internationalised domain with look-alike characters, displayed as {shown}"))
        else:
            findings.append((0.2, "Internationalised domain name"))
    if domain in SHORTENERS or host in SHORTENERS:
        findings.append((0.3, "URL shortener hides the destination"))
    tld = split.suffix.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        findings.append((0.3, f"Top-level domain .{tld} is often abused"))
    free = next((h for h in FREE_HOSTS if host == h or host.endswith("." + h)), None)
    if free:
        findings.append((0.35, f"Hosted on a free platform that anyone can use ({free})"))
    elif split.is_private and not is_ip:
        findings.append((0.2, f"Hosted on a free or shared platform ({split.suffix})"))
    if re.search(r"(^|\.)google\.[a-z.]+/(goto|url|amp/s)\b|(^|\.)bing\.com/ck/|(^|\.)linkedin\.com/(slink|redir)|(^|\.)youtube\.com/redirect", host + parts.path):
        findings.append((0.4, "Uses a trusted site only as a redirect to hide the destination"))
    if split.subdomain.count(".") >= 3:
        findings.append((0.2, "Unusually deep subdomain chain"))
    if host.count("-") >= 3:
        findings.append((0.2, "Many hyphens in the host name"))
    brand = None if is_ip else brand_in(host)
    if brand and not owns(brand, host):
        findings.append((0.6, f"Host name contains “{brand}” but the domain does not belong to it"))
    lure = LURE_WORDS.search(skeleton(host + unquote(parts.path)))
    if lure and not any(domain in d for d in BRANDS.values()):
        findings.append((0.2, f"Lure word in the address: “{lure.group(1)}”"))
    if parts.scheme.lower() == "http":
        findings.append((0.1, "Not encrypted (http)"))
    if port and port not in (80, 443):
        findings.append((0.25, f"Unusual port {port}"))
    shown_url = re.search(r"(?:https?://|www\.)[^\s/]+|\b[a-z0-9-]+\.(?:com|net|org|fr|de|co\.uk|gov)\b", label or "", re.I)
    if shown_url:
        value = shown_url.group(0)
        shown_host = host_of(value if "://" in value else "http://" + value)
        if shown_host and registered_domain(shown_host) != domain:
            findings.append((0.35, f"Link text shows {shown_host} but opens {host}"))
    score = combine(w for w, _ in findings)
    return {"url": url, "defanged": defang(url), "host": host, "domain": domain, "text": label, "score": score,
            "status": "suspicious" if score >= 0.4 else "clean",
            "findings": [{"weight": w, "message": m} for w, m in findings]}


def combine(weights):
    """Noisy-OR: independent signals add up but never exceed 1."""
    rest = 1.0
    for weight in weights:
        rest *= 1 - min(max(weight, 0), 0.99)
    return round(1 - rest, 4)
