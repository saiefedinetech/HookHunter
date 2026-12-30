import io
import time

import pytest

import app as web
from hookhunter import analyzer
from test_engine import BAD, make


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(analyzer.intel, "lookup", lambda u, f, e=True: ([], {}))
    monkeypatch.setattr(analyzer.intel, "domain_dates", lambda d: {})
    web._hits.clear()
    return web.app.test_client()


def upload(client, raw, name="mail.eml"):
    return client.post("/new", data={"mode": "email", "file": (io.BytesIO(raw), name)})


def test_pages(client):
    for path in ("/", "/new", "/history", "/about", "/healthz"):
        assert client.get(path).status_code == 200
    assert client.get("/analysis/" + "0" * 32).status_code == 404
    assert client.get("/analysis/..%2f..%2fetc").status_code == 404


def test_full_flow_and_escaping(client):
    raw = make('"<script>alert(1)</script>" <a@evil.top>', "<img src=x onerror=alert(1)>", "http://evil.top/<b>", auth=BAD)
    page = client.get(upload(client, raw).location)
    html = page.get_data(as_text=True)
    assert "<script>alert" not in html and "<img src=x" not in html and 'href="http://evil' not in html
    assert "default-src 'none'" in page.headers["Content-Security-Policy"]
    assert "max-age=31536000" in page.headers["Strict-Transport-Security"]
    ident = page.request.path.rsplit("/", 1)[1]
    assert client.get(f"/analysis/{ident}/report.pdf").data.startswith(b"%PDF")
    assert client.get(f"/analysis/{ident}.json").json["id"] == ident
    other = web.app.test_client()
    assert ident not in other.get("/history").get_data(as_text=True) and ident in client.get("/history").get_data(as_text=True)
    assert other.post(f"/analysis/{ident}/delete").status_code == 403
    assert client.post(f"/analysis/{ident}/delete").status_code == 303
    assert client.get(f"/analysis/{ident}").status_code == 404


def test_bad_input(client):
    assert upload(client, b"MZ", "a.exe").status_code == 400
    assert upload(client, b"", "a.eml").status_code == 400
    assert client.post("/new", data={"mode": "url", "url": "javascript:alert(1)"}).status_code == 400


def test_rate_limit(client):
    codes = [client.post("/new", data={"mode": "url", "url": "example.com"}).status_code for _ in range(16)]
    assert codes[0] == 303 and codes[-1] == 429


def test_limit_ignores_invented_address(client, monkeypatch):
    monkeypatch.setenv("RENDER", "true")
    web._hits.clear()
    codes = [client.post("/new", data={"mode": "url", "url": "example.com"},
                         headers={"X-Forwarded-For": f"9.9.9.{i}", "CF-Connecting-IP": "8.8.8.8"}).status_code for i in range(16)]
    assert codes[0] == 303 and codes[-1] == 429


def test_heavy_html_is_cut(client):
    head = b"From: a@b.com\r\nTo: c@d.com\r\nSubject: hi\r\nContent-Type: text/html\r\n\r\n"
    start = time.monotonic()
    page = client.get(upload(client, head + b"<" * 2_000_000).headers["Location"])
    assert page.status_code == 200 and "Unusually heavy HTML" in page.get_data(as_text=True)
    upload(client, head.replace(b"/html", b"/plain") + b"a" * 60_000)  # one long line without spaces
    assert time.monotonic() - start < 10


def test_samples_open(client):
    assert len(web.SAMPLES) == 10
    for ident in web.SAMPLES:
        assert client.get(f"/analysis/{ident}").status_code == 200
