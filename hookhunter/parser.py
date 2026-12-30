"""Reads .eml bytes. Attachments stay in memory: they are hashed and inspected, never opened or run."""
import base64
import hashlib
import io
import re
import zipfile
from email import message_from_bytes, policy
from email.utils import getaddresses, parseaddr

from bs4 import BeautifulSoup

from . import qr
from .textutil import clean

EXECUTABLE = {"exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi", "jar", "lnk", "pif",
              "cpl", "dll", "reg", "apk", "chm", "msc", "appx"}
CONTAINER = {"iso", "img", "vhd", "vhdx", "one", "cab", "ace"}
MACRO = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "xlsb"}
WEB = {"html", "htm", "shtml", "xhtml", "mht", "svg"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tar", "tgz"}
DOCUMENT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "csv", "rtf"}
_MAGIC = [(b"MZ", "exe"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z"),
          (b"\xd0\xcf\x11\xe0", "ole"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"), (b"{\\rtf", "rtf")]
_ZIP_BASED = {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "xlsb", "jar", "apk", "odt", "ods", "appx"}


# Real newsletters stay far below this. Millions of tags would keep the server busy for a long time.
MAX_TAGS = 60_000


class NotAnEmail(ValueError):
    """The uploaded file has no email headers."""


def hashes(data):
    return {"md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest()}


def _header(msg, name):
    """First header value as text. Broken headers must not stop an analysis."""
    try:
        value = msg.get(name)
    except Exception:
        value = next((v for k, v in getattr(msg, "_headers", []) if k.lower() == name.lower()), None)
    return re.sub(r"\s+", " ", str(value)).strip() if value is not None else ""


def _headers(msg, name):
    try:
        return [re.sub(r"\s+", " ", str(v)) for v in msg.get_all(name, [])]
    except Exception:
        return [re.sub(r"\s+", " ", str(v)) for k, v in msg._headers if k.lower() == name.lower()]


def authentication(msg):
    """SPF, DKIM and DMARC as recorded by the receiving server.

    Only the topmost header is used: servers add theirs on top, so lower ones may be forged by the sender.
    """
    result = {k: {"result": "none", "detail": "No result recorded in the headers"} for k in ("spf", "dkim", "dmarc")}
    source = None
    for name in ("Authentication-Results", "ARC-Authentication-Results"):
        values = _headers(msg, name)
        if not values:
            continue
        for key in result:
            if result[key]["result"] != "none":
                continue
            matches = re.findall(rf"\b{key}\s*=\s*([a-z]+)([^;]*)", values[0], re.I)
            if matches:
                # Several DKIM signatures can be listed; one that passes is enough.
                value, detail = next((m for m in matches if m[0].lower() == "pass"), matches[0])
                result[key] = {"result": value.lower(), "detail": detail.strip()[:300] or name}
                source = source or name
    received = _headers(msg, "Received-SPF")
    if result["spf"]["result"] == "none" and received:
        result["spf"] = {"result": received[0].split()[0].lower().strip(":;"), "detail": received[0][:300]}
        source = source or "Received-SPF"
    for item in result.values():
        item["state"] = {"pass": "pass", "bestguesspass": "weak", "fail": "fail", "softfail": "fail",
                         "permerror": "fail"}.get(item["result"], "none")
    return result, source


def _pdf_links(data):
    found = re.findall(rb"/URI\s*\((https?://(?:[^()\\]|\\.)+)\)", data)
    if not found:
        try:
            from pypdf import PdfReader
            for page in list(PdfReader(io.BytesIO(data)).pages)[:15]:
                for ref in page.get("/Annots") or []:
                    action = ref.get_object().get("/A") or {}
                    if str(action.get("/URI", "")).startswith("http"):
                        found.append(str(action["/URI"]).encode())
        except Exception:
            pass
    return [u.decode("latin-1").replace("\\", "") for u in found[:50]]


def inspect_attachment(name, content_type, data):
    """Static checks on one attachment."""
    findings, links = [], []
    parts = name.lower().rsplit("/", 1)[-1].split(".")
    ext = parts[-1].strip() if len(parts) > 1 else ""
    kind = next((k for magic, k in _MAGIC if data.startswith(magic)), "")
    if ext in EXECUTABLE:
        findings.append((0.8, f"Executable or script file (.{ext})"))
    elif kind == "exe":
        findings.append((0.85, "Windows program disguised with another file type"))
    if ext in CONTAINER:
        findings.append((0.6, f"Disk image or container (.{ext}) used to bypass mail filters"))
    if ext in MACRO:
        findings.append((0.55, f"Office file with macros (.{ext})"))
    if len(parts) > 2 and parts[-2] in DOCUMENT and ext in EXECUTABLE | WEB | CONTAINER | ARCHIVE:
        findings.append((0.5, f"Double extension (.{parts[-2]}.{ext})"))
    if ext in WEB or content_type == "text/html":
        findings.append((0.4, "Web page attached to an email"))
        page = data.decode("utf-8", "replace")
        if re.search(r"type\s*=\s*['\"]?password", page, re.I):
            findings.append((0.7, "Attached web page asks for a password"))
        if re.search(r"\b(atob|unescape|eval|fromCharCode)\s*\(", page):
            findings.append((0.5, "Attached web page contains obfuscated script"))
        links = re.findall(r"https?://[^\s\"'<>\\)]+", page)[:50]
    if ext == "pdf" and data and kind != "pdf" and b"%PDF" not in data[:1024]:
        findings.append((0.3, "Named .pdf but the content is not a PDF"))
    if kind == "pdf":
        links = _pdf_links(data)
        if re.search(rb"/(JavaScript|JS)\b", data):
            findings.append((0.4, "PDF contains JavaScript"))
        if re.search(rb"/(Launch|EmbeddedFile)\b", data):
            findings.append((0.35, "PDF can launch or carry another file"))
        if links:
            findings.append((0.15, f"PDF contains {len(links)} clickable link(s)"))
        if ext != "pdf":
            findings.append((0.25, "PDF without a .pdf extension"))
    if kind == "zip":
        try:
            entries = zipfile.ZipFile(io.BytesIO(data)).infolist()[:500]
            if any(e.flag_bits & 1 for e in entries):
                findings.append((0.45, "Password-protected archive, which blocks antivirus scanning"))
            bad = [e.filename for e in entries if e.filename.lower().rsplit(".", 1)[-1] in EXECUTABLE | CONTAINER]
            if bad and ext not in {"jar", "apk", "appx"}:
                findings.append((0.7, f"Archive contains {clean(bad[0])[:80]}"))
            if any("vbaproject.bin" in e.filename.lower() for e in entries) and ext not in MACRO:
                findings.append((0.5, "Office file contains macros"))
        except (zipfile.BadZipFile, ValueError, NotImplementedError):
            findings.append((0.15, "Damaged archive"))
        if ext and ext not in _ZIP_BASED:
            findings.append((0.2, f"Content is an archive but the name ends in .{ext}"))
    return findings, links


def _limit_tags(html):
    """Cut a page after MAX_TAGS tags. Returns the page and whether something was cut."""
    if html.count("<") <= MAX_TAGS:
        return html, False
    position = -1
    for _ in range(MAX_TAGS + 1):
        position = html.index("<", position + 1)
    return html[:position], True


def parse(raw):
    """Turn raw .eml bytes into a plain dictionary."""
    raw = raw.lstrip(b"\xef\xbb\xbf\r\n")
    msg = message_from_bytes(raw, policy=policy.default)
    names = {k.lower() for k, _ in msg._headers}
    if len(names & {"from", "to", "subject", "date", "received", "message-id", "return-path", "mime-version"}) < 2:
        raise NotAnEmail("This file does not look like an email. Export the original message as .eml and try again.")

    html, text, attachments, depth = [], [], [], 0
    qr_links, scanned = {}, 0
    for part in msg.walk():
        depth += 1
        if depth > 300:
            break
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        try:
            filename = part.get_filename()
        except Exception:
            filename = None
        try:
            disposition = part.get_content_disposition()
        except Exception:
            disposition = None
        data = part.get_payload(decode=True) or b""
        inline_image = ctype.startswith("image/") and (disposition != "attachment" or part.get("Content-ID"))
        if ctype in ("text/html", "text/plain") and disposition != "attachment" and not filename:
            try:
                body = data.decode(part.get_content_charset() or "utf-8", "replace")
            except LookupError:
                body = data.decode("utf-8", "replace")
            (html if ctype == "text/html" else text).append(body)
        elif filename or disposition == "attachment" or ctype.startswith(("image/", "application/", "audio/", "video/")):
            if not data:
                continue
            name = clean(filename or "unnamed")[:200]
            if scanned < 20 and (ctype.startswith("image/") or data.startswith(b"%PDF")):
                scanned += 1
                for link in qr.links(data):
                    qr_links.setdefault(link, name)
            findings, links = ([], []) if inline_image else inspect_attachment(name, ctype, data)
            attachments.append({"name": name, "type": ctype, "size": len(data), "inline_image": bool(inline_image),
                                "links": links, "findings": findings, **hashes(data)})
    for image in re.findall(r"data:image/[a-z+]+;base64,([A-Za-z0-9+/=\s]{200,3000000})", "\n".join(html))[:10]:
        try:
            for link in qr.links(base64.b64decode(image)):
                qr_links.setdefault(link, "image in the message")
        except ValueError:
            pass
    html, text = "\n".join(html)[:2_000_000], "\n".join(text)[:1_000_000]
    html, cut = _limit_tags(html)
    plain = text
    if html:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup(["style", "script", "title"]):
            tag.decompose()
        plain += "\n" + soup.get_text(" ")

    from_raw = _header(msg, "From")
    name, address = parseaddr(from_raw)
    if "@" not in address:
        match = re.search(r"<([^<>\s]+@[^<>\s]+)>\s*$", from_raw)
        if match:
            name, address = from_raw[:match.start()].strip(' "'), match.group(1)
    auth, auth_source = authentication(msg)
    received = _headers(msg, "Received")
    ip = re.search(r"sender ip is ([0-9a-f.:]+)", " ".join(_headers(msg, "Authentication-Results")[:1]), re.I) \
        or re.search(r"client-ip=([0-9a-f.:]+)", " ".join(_headers(msg, "Received-SPF")[:1]), re.I)
    return {
        "from_name": name, "from_address": address.lower(), "from": from_raw,
        "to": clean(_header(msg, "To"))[:300], "subject_raw": _header(msg, "Subject"),
        "subject": clean(_header(msg, "Subject")), "date": clean(_header(msg, "Date")),
        "message_id": clean(_header(msg, "Message-ID")),
        "reply_to": [a.lower() for _, a in getaddresses(_headers(msg, "Reply-To")) if "@" in a],
        "return_path": parseaddr(_header(msg, "Return-Path"))[1].lower(),
        "sender_ip": ip.group(1) if ip else "", "received": [clean(r)[:500] for r in received[:20]],
        "auth": auth, "auth_source": auth_source, "bulk": bool(_header(msg, "List-Unsubscribe") or _header(msg, "List-Id")),
        "qr_links": qr_links, "html": html, "text": plain, "cut": cut, "attachments": attachments, "hashes": hashes(raw), "size": len(raw),
    }
