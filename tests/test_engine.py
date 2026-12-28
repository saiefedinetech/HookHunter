import base64
import io
import json
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pytest

from hookhunter import config, intel, parser, urls
from hookhunter.analyzer import analyze_email, analyze_url
from hookhunter.report import build_pdf
from hookhunter.textutil import defang, has_disguise, skeleton

MESSAGES = json.loads((Path(__file__).parent / "data" / "messages.json").read_text("utf-8"))


def make(sender="Alice <alice@example.com>", subject="Lunch", text="See you at noon.", html=None, auth=None, files=()):
    m = EmailMessage()
    if auth:
        m["Authentication-Results"] = auth
    m["From"], m["To"], m["Subject"] = sender, "bob@example.org", subject
    m["Date"] = "Sun, 27 Dec 2026 10:00:00 +0000"
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data in files:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()


GOOD = "mx.example.org; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass"
BAD = "mx.example.org; spf=fail smtp.mailfrom=x.com; dkim=fail (bad signature); dmarc=fail action=none"


def test_ordinary_mail_is_low_risk():
    r = analyze_email(make(auth=GOOD), online=False)
    assert r["verdict"] == "Low risk" and r["findings"] == []


def test_phishing_mail():
    raw = make('"PayPal Support" <a@paypa1-alerts.top>', "Your account has been suspended", "Verify your account now",
               '<a href="http://paypal.com.login-check.xyz/a">https://www.paypal.com</a>', BAD)
    r = analyze_email(raw, online=False)
    assert r["verdict"] == "Phishing"
    assert [r["email"]["auth"][k]["state"] for k in ("spf", "dkim", "dmarc")] == ["fail"] * 3
    assert any("Link text shows" in f["message"] for f in r["urls"][0]["findings"])


def test_only_top_authentication_header_counts():
    raw = b"Authentication-Results: mx.real; spf=fail; dkim=none; dmarc=fail\r\nAuthentication-Results: forged; spf=pass; dkim=pass; dmarc=pass\r\n" + make()
    auth = parser.parse(raw)["auth"]
    assert auth["spf"]["state"] == "fail" and auth["dkim"]["state"] == "none"


def test_missing_authentication_is_not_a_failure():
    r = analyze_email(make(), online=False)
    assert r["email"]["auth"]["spf"]["state"] == "none" and r["verdict"] == "Low risk"


def test_hashes_and_attachment_rules():
    import hashlib
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w") as z:
        z.writestr("invoice.pdf.exe", b"MZ")
    r = analyze_email(make(files=[("invoice.zip", box.getvalue()), ("scan.pdf.html", b"<input type='password'>")]), online=False)
    by = {a["name"]: a for a in r["attachments"]}
    assert by["invoice.zip"]["sha256"] == hashlib.sha256(box.getvalue()).hexdigest()
    assert by["invoice.zip"]["status"] == by["scan.pdf.html"]["status"] == "suspicious"
    assert r["verdict"] == "Phishing"


def test_not_an_email():
    with pytest.raises(parser.NotAnEmail):
        analyze_email(b"hello world", online=False)


@pytest.mark.parametrize("raw", [
    b"From: =?bad?q?x\r\nSubject: =?utf-8?b?%%%?=\r\nDate: nonsense\r\nTo: <>\r\n\r\nx",
    b"From: a@b.com\r\nSubject: x\r\nContent-Type: text/html; charset=no-such\r\n\r\n<a href='http://[bad'>x</a><a href='http://a.b:99999/'>y</a>",
    b"From: a@b.com\r\nTo: c@d.e\r\nContent-Type: multipart/mixed\r\n\r\nno boundary"])
def test_broken_mail_does_not_crash(raw):
    build_pdf(analyze_email(raw, online=False))


def test_lookalikes():
    assert skeleton("С\U000e0144оіnbа\U000e0144sе") == "coinbase" and has_disguise("Соіnbase")
    assert all(not has_disguise(x) for x in MESSAGES["plain"]) and not has_disguise("❤️ Anna")


@pytest.mark.parametrize("url,text", [("http://1.2.3.4/login", "raw IP"), ("https://google.com@evil.com/", "@ sign"),
                                      ("https://xn--bestchnge-b3a.com", "look-alike"), ("https://bit.ly/x", "shortener"),
                                      ("https://paypal-login.netlify.app", "paypal")])
def test_url_rules(url, text):
    assert any(text in f["message"] for f in urls.check(url)["findings"])


def test_real_brand_domains_are_clean():
    for url in ("https://www.paypal.com/signin", "https://accounts.google.com/", "https://login.microsoftonline.com/"):
        assert urls.check(url)["status"] == "clean"


def test_wrapped_links_and_defang():
    assert urls.unwrap("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.com%2Fa&data=1") == "https://evil.com/a"
    assert defang("https://a.b.com/x.html") == "hxxps://a[.]b[.]com/x.html"


@pytest.mark.parametrize("bad", ["", "javascript:alert(1)", "file:///etc/passwd", "http://", "nodots"])
def test_bad_urls_rejected(bad):
    with pytest.raises(ValueError):
        analyze_url(bad, online=False)


class Fake:
    def __init__(self, body, code=200):
        self.body, self.status_code = body, code

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise intel.requests.HTTPError(str(self.status_code))


def fake_api(monkeypatch, **answers):
    def request(method, url, **kw):
        assert "timeout" in kw
        return next((v for k, v in answers.items() if k in url), Fake({}, 404))
    monkeypatch.setattr(intel.requests, "request", request)
    monkeypatch.setattr(config, "VT_API_KEY", "k")
    monkeypatch.setattr(config, "ABUSECH_AUTH_KEY", "k")


def test_lookups_drive_the_verdict(monkeypatch):
    stats = {"malicious": 9, "suspicious": 0, "harmless": 60, "undetected": 1}
    fake_api(monkeypatch, virustotal=Fake({"data": {"attributes": {"last_analysis_stats": stats}}}), urlscan=Fake({"results": []}),
             phishtank=Fake({"results": {"in_database": True, "verified": "y", "valid": "y", "phish_id": 7, "phish_detail_page": "https://x"}}),
             abuse=Fake({"query_status": "ok", "data": [{"signature": "AgentTesla"}]}))
    r = analyze_email(make(text="https://plain.example/a", files=[("a.bin", b"abc")]))
    summary = {s["service"]: s["summary"] for s in r["intel_summary"]}
    assert summary == {"virustotal": "Malicious: 9/70", "urlscan": "No existing scan", "phishtank": "Verified phish #7",
                       "malwarebazaar": "Known sample: AgentTesla"}
    assert r["verdict"] == "Phishing" and r["url_counts"]["malicious"] == r["attachment_counts"]["malicious"] == 1


def test_urlscan_without_key_uses_public_tags(monkeypatch):
    monkeypatch.setattr(config, "URLSCAN_API_KEY", "")
    for tags, status in ((["phishing"], "suspicious"), ([], "error")):
        fake_api(monkeypatch, search=Fake({"results": [{"_id": "x", "task": {"tags": tags}}]}))
        assert intel.urlscan("https://a.example/")["status"] == status
    monkeypatch.setattr(config, "URLSCAN_API_KEY", "k")
    fake_api(monkeypatch, search=Fake({"results": [{"_id": "x"}]}), result=Fake({"verdicts": {"overall": {"malicious": True}}}))
    assert intel.urlscan("https://a.example/")["status"] == "malicious"


def test_one_unverified_report_is_not_enough(monkeypatch):
    fake_api(monkeypatch, urlscan=Fake({"results": []}), phishtank=Fake({"results": {"in_database": True, "verified": False, "valid": False}}))
    assert analyze_url("https://www.wikipedia.org/")["verdict"] == "Low risk"
    bad = analyze_url("https://account-verify.top/login")
    assert bad["verdict"] == "Suspicious" and any("not yet verified" in f["message"] for f in bad["findings"])


def test_failed_lookup_is_never_shown_as_safe(monkeypatch):
    fake_api(monkeypatch, virustotal=Fake({}, 500), urlscan=Fake({}, 429), phishtank=Fake({}, 509), abuse=Fake({"query_status": "unknown_auth_key"}))
    r = analyze_url("https://example.com/")
    assert {s["status"] for s in r["intel_summary"]} == {"error", "skipped"}


# A QR code that holds https://login-check.example.top/a
QR = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAJQAAACUAQAAAABdRz15AAABOUlEQVR4Xu1Wu23FQAyjjNdTG3j/sW4DaQIGPF+aBKnkMqoEAyYkfmSH8LP6+v"
    "UI+H/2JwcRkQAScdohV5QQ2dW12zn3kRDuJtPtDO9zvNFFQ+2a7HvwolINPZATPL+rQiXDkqiGeCEEwO+tAdYoHx/AkjbuheQTvsm+kEiyJEGU"
    "mxrioarIKhAscYynLQJBoog53h6OoIl8Y9+yXwz2AM/23dxzw4nrcc5Ej8su7kS3vbLQczy0dbi7rQhqNp/9V7SsQuEV/haw1Cd193Bfz7dDRu"
    "6IvKDv8sa1fEsZr/Bnl9jMMI0z/0G7SAeXGuftwv6oLUT5oPb0nloPW8ZWEeVxR/fK2Yq0TQh0EDnz88lqYSFT5eM/za8r606txE7x5B4c/kyc"
    "rafpvb/MWiCQJ3BD/uL/f3Kk7xdp5MAToMqctgAAAABJRU5ErkJggg=="
)


def test_link_in_qr_code():
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "HR <hr@example.com>", "bob@example.org", "Document"
    m.set_content("Scan the code")
    m.add_attachment(QR, maintype="image", subtype="png", filename="code.png")
    r = analyze_email(m.as_bytes(), online=False)
    assert r["urls"][0]["url"] == "https://login-check.example.top/a" and "QR code" in r["urls"][0]["text"]
    assert any("QR code" in f["message"] for f in r["findings"])


@pytest.mark.parametrize("age,weight", [(3, 0.55), (60, 0.35), (900, None)])
def test_new_domain_raises_the_score(monkeypatch, age, weight):
    from datetime import datetime, timedelta, timezone
    day = (datetime.now(timezone.utc) - timedelta(days=age)).strftime("%Y-%m-%dT00:00:00Z")
    fake_api(monkeypatch, rdap=Fake({"events": [{"eventAction": "registration", "eventDate": day}]}), urlscan=Fake({"results": []}))
    r = analyze_url("https://fresh-domain.com/")
    assert r["domains"][0]["age_days"] in (age, age + 1)
    assert [f["weight"] for f in r["findings"] if f["category"] == "Domain age"] == ([weight] if weight else [])
    build_pdf(r)


@pytest.mark.parametrize("language", MESSAGES["lures"])
def test_lures_in_other_languages(language):
    subject, text = MESSAGES["lures"][language]
    r = analyze_email(make("Customer Service <info@mail-alert.top>", subject, text + " https://account-check.top/verify"), online=False)
    labels = " ".join(f["message"] for f in r["findings"])
    assert r["verdict"] == "Phishing" and "Pressure or threat" in labels and "Asks for account" in labels


@pytest.mark.parametrize("sender,link", MESSAGES["legitimate"])
def test_real_brand_senders_are_low_risk(sender, link):
    assert analyze_email(make(sender, "Monthly statement", "Your statement is available. " + link), online=False)["verdict"] == "Low risk"


def test_brand_in_text_and_free_address():
    r = analyze_email(make("Client Service <abc123@gmail.com>", "Invoice", "Your Netflix subscription will be renewed. Netflix charged $300."), online=False)
    messages = " ".join(f["message"] for f in r["findings"])
    assert "Text speaks for “netflix”" in messages and "free gmail.com address" in messages
