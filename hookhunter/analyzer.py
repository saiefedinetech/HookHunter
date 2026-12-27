"""Combines all checks into one verdict. Every point of the score is explained by a finding."""
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from . import __version__, intel, parser, urls
from .textutil import clean, defang, has_disguise, skeleton

PHISHING, SUSPICIOUS = 0.70, 0.40

_URGENCY = re.compile(
    r"\burgent|immediate(ly)? action|action required|within \d+ (hours|days)|\d+ hours?\b.{0,40}(cancel|suspend|clos|delet)|"
    r"\b(account|id|access|membership|subscription|storage|cloud|photos)\b.{0,60}\b(suspend\w*|locked|limited|restricted|expir\w+|clos(e|ed|ure)|terminat\w*|cancel\w*)\b|"
    r"\b(payment|renewal|billing)\b.{0,40}\b(fail|declin|unsuccessful|issue|problem)|unusual (activity|sign)|unauthori[sz]ed (access|transaction|login|sign|charge|payment)|"
    r"\b(blocked|locked|suspended|limited|disabled|deactivated) (your|access to your)\b|"
    r"(lose|loss of) access|final (notice|warning)|dernier rappel|laatste (oproep|kans|herinnering)|letzte (chance|erinnerung|mahnung)|ultimo aviso|"
    r"atraso.{0,30}pagamento|will be (deleted|blocked|removed)|compte.{0,40}(suspendu|bloque|limite|desactive)|derniere? (chance|rappel|avis)|"
    r"paiement.{0,30}(refuse|echoue)|sous \d+ ?h|konto.{0,40}(gesperrt|eingeschrankt)|cuenta.{0,40}(bloquead|suspendid)|"
    r"conta.{0,40}(bloquead|suspens)|pontos.{0,40}(expir|venc)|"
    r"votre (carte|colis|dossier|abonnement).{0,60}(suspendu|bloque|expire|en attente|desactive|refuse)|frais de (livraison|douane|port)|impaye|"
    r"mise a jour obligatoire|action requise|" + skeleton(
        r"(حسابك|بطاقتك|محفظتك|اشتراكك).{0,60}(تعليق|معلق|إيقاف|موقوف|حظر|محظور|تجميد|مجمد|انتهت|ستنتهي|إغلاق|غلق)|"
        r"(تعليق|إيقاف|حظر|تجميد|إغلاق|غلق).{0,30}(حسابك|بطاقتك|محفظتك|اشتراكك)|خلال \d+ ساع|إجراء فوري|إشعار نهائي|آخر إنذار|"
        r"فشل.{0,30}الدفع|رسوم (التوصيل|الجمارك)"), re.S)
_CREDENTIAL = re.compile(
    r"\b(verify|confirm|update|validate|review)\b.{0,40}\b(account|identity|password|payment|billing|information|details|card)|"
    r"\b(enter|provide)\b.{0,30}\b(password|pin|card)\b|seed phrase|recovery phrase|(verifi|confirm|mettez a jour).{0,40}(compte|identite|paiement|coordonnees)|"
    r"(bestatigen|aktualisieren).{0,40}(konto|daten|zahlung)|(verifique|confirme|actualice|atualize).{0,40}(cuenta|conta|datos|dados|pago)|"
    r"(saisir|saisissez|entrez|communiquez|renseignez).{0,40}(mot de passe|code|carte|identifiants?)|" + skeleton(
        r"(تأكيد|أكد|تحديث|حدث|تحقق من|أدخل|إدخال).{0,40}(حسابك|معلوماتك|بياناتك|هويتك|كلمة السر|كلمة المرور|الرقم السري|بطاقتك)"), re.S)
_REWARD = re.compile(
    r"you('ve| have)? (won|been selected)|claim (your|up to)|free (spins|gift)|gift card|tax refund|refund is ready|lottery|"
    r"inheritance|beneficiary|donat(e|ion).{0,40}(million|\$|€)|\d+% (bonus|boost)|vous avez gagne|heritage|erbe\b|erbenberechtig|gewonnen|"
    r"exklusives? .{0,30}(set|geschenk)|premio|(your|pending|free) (reward|gift|prize|payout)\b|votre cadeau|gewinne (jetzt|ein)|gratis (spins|cadeau)|"
    r"lost funds|next of kin|atm card|million (us )?(dollars|usd|euros?)|abandoned (package|consignment)|unclaimed|\bvous avez ete (selectionne|tire)|recevoir votre (cadeau|remboursement)|"
    r"mabrouk.{0,60}(rba7|rbe7|cadeau|kado)|" + skeleton(r"مبروك.{0,60}(ربحت|فزت|جائزة|هدية)|(ربحت|فزت) |استلم.{0,20}(جائزتك|هديتك)|هدية مجانية"), re.S)
_RENEWAL = re.compile(r"\b(subscription|membership|plan|antivirus|protection)\b.{0,80}\b(renew(s|ed|al)?|charged|debited|payment notice)\b|"
                      r"\babonnement\b.{0,80}\b(renouvel\w*|active|confirme|preleve\w*|debite\w*)\b", re.S)
# Brands that are ordinary words or that every newsletter footer mentions are not looked for in the text.
_NOT_IN_TEXT = {"orange", "apple", "chase", "ups", "steam", "outlook", "ledger", "norton", "blockchain", "antai", "impots", "google", "gmail",
                "facebook", "instagram", "whatsapp", "linkedin", "telegram", "spotify", "adobe", "ebay", "microsoft", "mastercard", "topnet",
                "americanexpress", "fedex", "docusign", "santander", "revolut", "kraken"}
_GAMBLING = re.compile(r"\b(casinos?|free ?spins?|\d+ (free |bonus )?spins|jackpot|slots?|roulette|welcome (bonus|match)|freispiele|"
                       r"deposit bonus|\d+ ?% (\w+ )?(bonus|boost|match)|no deposit|crypto (bonus|airdrop)|airdrop)\b")
_INVOICE_LURE = re.compile(r"\b(see|open|find|view|download|check)\b.{0,40}\b(attached|attachment|enclosed|pdf|document|invoice|voicemail|fax)\b", re.S)
_ADVANCE_FEE = re.compile(r"beloved (friend|one)|fund release|release of (your|the) fund|\b(barrister|philanthropist|charity donor)\b|"
                          r"business proposal|late (husband|client)|bank plc|deceased", re.S)
_FREEMAIL = {"gmail.com", "hotmail.com", "outlook.com", "live.com", "yahoo.com", "yahoo.fr", "hotmail.fr", "aol.com", "icloud.com", "gmx.com",
             "gmx.de", "mail.ru", "yandex.com", "proton.me", "protonmail.com"}
_CALLBACK = re.compile(r"(call|contact|phone).{0,60}(\+?1?[\s(.-]*\d{3}[\s).-]*\d{3}[\s.-]*\d{4})", re.S)


def _email_findings(mail):
    """Findings from headers and body, as (weight, category, message)."""
    out = []
    domain = mail["from_address"].rpartition("@")[2]
    from_domain = urls.registered_domain(domain)
    for key, weight in (("spf", 0.3), ("dkim", 0.25), ("dmarc", 0.4)):
        item = mail["auth"][key]
        if item["state"] == "fail":
            out.append((weight, "Authentication", f"{key.upper()} failed ({item['result']})"))
        elif item["state"] == "none" and mail["auth_source"]:
            out.append((0.1, "Authentication", f"{key.upper()} gave no valid result ({item['result']})"))
    if not domain or "." not in domain:
        out.append((0.3, "Sender", "The sender address is missing or invalid"))

    if has_disguise(mail["from_name"]):
        out.append((0.65, "Sender", f"Sender name uses hidden or look-alike characters to imitate “{skeleton(mail['from_name'])[:60]}”"))
    if has_disguise(mail["subject_raw"]):
        out.append((0.45, "Content", "Subject uses hidden or look-alike characters"))
    brand = urls.brand_in(mail["from_name"])
    if brand and not urls.owns(brand, domain):
        out.append((0.6, "Sender", f"Sender name says “{brand}” but the address is at {domain or 'an unknown domain'}"))
    else:
        brand = urls.brand_in(domain)
        if brand and not urls.owns(brand, domain):
            out.append((0.55, "Sender", f"Sender domain {domain} imitates “{brand}”"))
    named = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", mail["from_name"])
    if named and urls.registered_domain(named.group(1)) != from_domain:
        out.append((0.5, "Sender", f"Sender name shows a different address ({named.group(0)})"))
    if re.search(r"[a-z0-9]{24,}", domain):
        out.append((0.35, "Sender", "Sender domain looks randomly generated"))
    other = [a for a in mail["reply_to"] if urls.registered_domain(a.rpartition("@")[2]) != from_domain]
    if other and from_domain:
        out.append((0.12 if mail["bulk"] else 0.25, "Sender", f"Replies go to another domain ({other[0]})"))

    body = skeleton(mail["subject_raw"] + "\n" + mail["text"][:60000])
    body = re.sub(r"[ \t\r\f\v\xa0]+", " ", body)
    lures = 0
    for pattern, weight, label in ((_URGENCY, 0.3, "Pressure or threat"), (_CREDENTIAL, 0.25, "Asks for account or payment details"),
                                   (_REWARD, 0.3, "Promises money or a reward"),
                                   (_GAMBLING, 0.35, "Gambling or bonus offer"),
                                   (_ADVANCE_FEE, 0.35, "Typical advance-fee scam wording"),
                                   (_RENEWAL, 0.2, "Mentions a subscription renewal or charge")):
        match = pattern.search(body)
        if match:
            lures += 1
            quote = re.sub(r"\s+", " ", match.group(0))[:90]
            out.append((weight, "Content", f"{label}: “{quote}”"))
    if not mail["html"] or len(body) < 6000:
        if _CALLBACK.search(body) and _URGENCY.search(body):
            out.append((0.25, "Content", "Pushes the reader to call a phone number"))
    if re.search(r"<form\b", mail["html"], re.I):
        out.append((0.25, "Content", "Message contains a form"))
    if re.search(r"type\s*=\s*['\"]?password", mail["html"], re.I):
        out.append((0.6, "Content", "Message asks for a password directly"))
    if has_disguise(mail["text"][:60000]) and not has_disguise(mail["from_name"]):
        out.append((0.35, "Content", "Text uses hidden or look-alike characters to avoid filters"))
    without_links = re.sub(r"\S*(://|[/=&%+])\S*", " ", mail["text"][:60000])
    if any(re.search(r"\d", t) and re.search(r"[a-z]", t) and re.search(r"[A-Z]", t)
           for t in re.findall(r"(?<!\S)[A-Za-z0-9]{60,}(?!\S)", without_links)):
        out.append((0.45, "Content", "Contains a long block of random characters, a trick to get past spam filters"))
    if domain.rsplit(".", 1)[-1] in urls.RISKY_TLDS:
        out.append((0.25, "Sender", f"Sender domain ends in .{domain.rsplit('.', 1)[-1]}, which is often abused"))
    if re.search(r"[\U0001F300-\U0001FAFF]", mail["from_name"]):
        out.append((0.2, "Sender", "Sender name uses emoji to attract attention"))
    if not re.search(r"[^\s@]+@[^\s@]+", mail["to"]):
        out.append((0.1, "Sender", "No visible recipient"))
    named_in_text = None if not lures or (brand and from_domain not in _FREEMAIL) else _brand_in_text(body)
    if named_in_text and domain and not urls.owns(named_in_text, domain):
        out.append((0.3, "Content", f"Text speaks for “{named_in_text}” but the sender is {domain}"))
    if lures and from_domain in _FREEMAIL and re.search(r"\b(service|support|customer|team|payment|billing|account|invoice|order|bank|admin|security|department)\b",
                                                         skeleton(mail["from_name"] + " " + mail["subject_raw"])):
        out.append((0.3, "Sender", f"Speaks as a company but writes from a free {from_domain} address"))
    if any(not a["inline_image"] for a in mail["attachments"]) and _INVOICE_LURE.search(body):
        out.append((0.2, "Content", "Pushes the reader to open the attachment"))
    subject_brand = urls.brand_in(mail["subject_raw"])
    if subject_brand and domain and not urls.owns(subject_brand, domain) and not mail["bulk"] and not brand:
        out.append((0.25, "Content", f"Subject names “{subject_brand}” but the sender is {domain}"))
    return out


def _brand_in_text(body):
    """A brand named at least twice in the message, or None."""
    words = re.findall(r"[a-z0-9]+", body)
    for name in urls.BRANDS:
        if name not in _NOT_IN_TEXT and words.count(name) >= 2:
            return name
    return urls.brand_in(" ".join(re.findall(r"[\u0600-\u06ff ]+", body)))


def _age_findings(dates, sent=None):
    """Findings for domains that were very new when the message was sent, or are very new now."""
    out, rows, today = [], [], datetime.now(timezone.utc).date()
    for name, registered in dates.items():
        age = (today - registered).days
        at_sending = (sent - registered).days if sent else age
        if 0 <= at_sending < age:
            age = at_sending
        rows.append({"domain": name, "registered": registered.isoformat(), "age_days": max(age, 0)})
        if age < 90:
            unit = "the same day as" if age < 1 else f"{age} day{'s' if age > 1 else ''} before"
            out.append((0.55 if age < 31 else 0.35, "Domain age", f"Domain {name} was registered {unit} {'the message' if sent else 'this check'}"))
    return out, rows


def _lookup(records, files, domains, online):
    """Threat intelligence and domain dates, fetched side by side."""
    if not online:
        return *intel.lookup([r["url"] for r in records], [a["sha256"] for a in files], False), {}
    known = {d for names in urls.BRANDS.values() for d in names}
    with ThreadPoolExecutor(max_workers=1) as pool:
        dates = pool.submit(intel.domain_dates, [d for d in domains if d not in known and d not in urls.SHORTENERS])
        results, notes = intel.lookup([r["url"] for r in records], [a["sha256"] for a in files], True)
        return results, notes, dates.result()


def _finish(result, findings, records, results, notes):
    """Merge lookups into the records, then compute verdict and confidence."""
    for item in results:
        for record in records:
            if item["target"] in (record.get("url"), record.get("sha256")):
                record.setdefault("intel", []).append(item)
                if item["status"] == "malicious":
                    record["status"] = "malicious"
                elif item["status"] == "suspicious" and record["status"] == "clean":
                    record["status"] = "suspicious"
    heuristic = urls.combine(w for w, _, _ in findings)
    seen = set()
    for item in results:
        # The same service repeating itself for several links counts once.
        if item["status"] in intel.WEIGHTS and (item["service"], item["status"]) not in seen:
            seen.add((item["service"], item["status"]))
            target = item["target"] if len(item["target"]) == 64 else defang(item["target"])
            findings.append((intel.WEIGHTS[item["status"]], "Threat intelligence", f"{item['label']}: {item['summary']} — {target[:120]}"))
    score = urls.combine(w for w, _, _ in findings)
    verdict = "Phishing" if score >= PHISHING else "Suspicious" if score >= SUSPICIOUS else "Low risk"
    if verdict == "Low risk":
        confidence = 1 - score
    else:
        confidence = score
    result.update({
        "score": score, "heuristic_score": heuristic, "verdict": verdict,
        "confidence": round(min(confidence, 0.999) * 100, 1),
        "findings": [{"weight": w, "category": c, "message": clean(m)} for w, c, m in sorted(findings, key=lambda f: -f[0])],
        "intel": results,
        "intel_summary": intel.summarise(results, notes, bool(result["urls"]), bool(result["attachments"])),
    })
    result["url_counts"] = {s: sum(u["status"] == s for u in result["urls"]) for s in ("malicious", "suspicious", "clean")}
    result["attachment_counts"] = {s: sum(a["status"] == s for a in result["attachments"]) for s in ("malicious", "suspicious", "clean")}
    return result


def _base(kind, name):
    return {"id": uuid.uuid4().hex, "kind": kind, "name": clean(name)[:200], "version": __version__,
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}


def _url_findings(records):
    """Only the worst link counts, so a long newsletter does not add up to a phishing verdict."""
    worst = max(records, key=lambda r: r["score"], default=None)
    if not worst:
        return []
    return [(f["weight"], "URL", f"{f['message']} — {defang(worst['host'])}") for f in worst["findings"]]


def analyze_email(raw, name="message.eml", online=True, results=None):
    """Analyse an .eml file. `results` can supply lookup results collected elsewhere."""
    mail = parser.parse(raw)
    links = urls.extract(mail["html"], mail["text"])
    known = {u["url"] for u in links}
    for att in mail["attachments"]:
        for link in att.pop("links"):
            if link not in known and urls.host_of(link):
                known.add(link)
                links.append({"url": link, "text": f"[in attachment {att['name']}]"})
    qr_links = {urls.unwrap(k): v for k, v in mail.pop("qr_links").items()}
    links = [u for u in links if u["url"] not in qr_links] + [{"url": u, "text": f"[in QR code: {n}]"} for u, n in qr_links.items() if urls.host_of(u)]
    records = sorted((urls.check(u["url"], u["text"]) for u in links), key=lambda r: -r["score"])
    findings = _email_findings(mail)
    # A list footer or unsubscribe link is normal in mail, so link evidence is scaled down for messages.
    if qr_links:
        findings.append((0.35, "URL", "Link hidden in a QR code, which mail filters often miss"))
    sender = urls.registered_domain(mail["from_address"].rpartition("@")[2])
    if links and sender and not mail["bulk"] and all(urls.registered_domain(u["host"]) != sender for u in records):
        findings.append((0.12, "URL", f"None of the links belong to the sender's domain ({sender})"))
    findings += [(round(w * 0.75, 3), c, m) for w, c, m in _url_findings(records)]
    for att in mail["attachments"]:
        score = urls.combine(w for w, _ in att["findings"])
        att["score"], att["status"] = score, "suspicious" if score >= 0.4 else "clean"
        findings += [(w, "Attachment", f"{m} — {att['name']}") for w, m in att["findings"]]
        att["findings"] = [{"weight": w, "message": m} for w, m in att["findings"]]
    files = [a for a in sorted(mail["attachments"], key=lambda a: -a["score"]) if not a["inline_image"]]
    notes, dates = {}, {}
    if results is None:
        results, notes, dates = _lookup(records, files, [sender] + [r["domain"] for r in records], online)
    try:
        sent = parsedate_to_datetime(mail["date"]).date()
    except (ValueError, TypeError, IndexError, OverflowError):
        sent = None
    age_findings, ages = _age_findings(dates, sent)
    findings += age_findings
    result = _base("email", name)
    result["domains"] = ages
    result.update({"email": {k: v for k, v in mail.items() if k not in ("html", "text", "attachments", "hashes", "subject_raw")},
                   "urls": records, "attachments": files, "hashes": mail["hashes"]})
    result["email"]["from"] = clean(result["email"]["from"])
    result["email"]["from_name"] = clean(result["email"]["from_name"])
    result["email"]["preview"] = re.sub(r"\s+", " ", clean(mail["text"]))[:600]
    return _finish(result, findings, records + files, results, notes)


def analyze_url(url, online=True, results=None):
    """Analyse one link."""
    url = url.strip()
    if not re.match(r"[a-z][a-z0-9+.-]*://", url, re.I):
        url = "http://" + url
    if not re.match(r"https?://[^\s]+$", url, re.I) or "." not in urls.host_of(url) and ":" not in urls.host_of(url) or len(url) > 4000:
        raise ValueError("Enter a full web address, for example https://example.com/login")
    record = urls.check(url)
    notes, dates = {}, {}
    if results is None:
        results, notes, dates = _lookup([record], [], [record["domain"]], online)
    age_findings, ages = _age_findings(dates)
    result = _base("url", defang(url))
    result["domains"] = ages
    result.update({"email": None, "urls": [record], "attachments": [], "hashes": parser.hashes(url.encode())})
    return _finish(result, _url_findings([record]) + age_findings, [record], results, notes)
