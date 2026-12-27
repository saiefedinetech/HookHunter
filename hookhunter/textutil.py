"""Text normalisation: reveals words hidden with look-alike or invisible characters."""
import json
import re
import unicodedata
from pathlib import Path

_PHRASES = json.loads((Path(__file__).parent / "data" / "phrases.json").read_text("utf-8"))

# Cyrillic and Greek letters often used in place of Latin ones.
_CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i", "ј": "j", "к": "k",
    "ӏ": "l", "м": "m", "о": "o", "р": "p", "ԛ": "q", "ѕ": "s", "т": "t", "у": "y", "х": "x",
    "ո": "n", "ν": "v", "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "η": "n", "ı": "i", "ɡ": "g",
})


def _invisible(ch):
    return unicodedata.category(ch) == "Cf" or 0xFE00 <= ord(ch) <= 0xFE0F or 0xE0100 <= ord(ch) <= 0xE01EF


def skeleton(text):
    """Lower-case Latin form of text with invisible characters, accents and look-alikes removed."""
    text = "".join(c for c in (text or "") if not _invisible(c))
    text = unicodedata.normalize("NFKD", text).lower()
    text = "".join(c for c in text if not unicodedata.combining(c))
    return text.translate(_CONFUSABLES)


def phrases(name):
    """Expressions for one kind of lure in every language of data/phrases.json, ready to match skeleton() text."""
    return [skeleton(p) for group in _PHRASES[name].values() for p in group]


def clean(text):
    """Text for display, without invisible and control characters."""
    return "".join(c for c in (text or "") if not _invisible(c) and (c in "\n\t" or unicodedata.category(c) != "Cc")).strip()


def has_disguise(text):
    """True when one word mixes Latin with Cyrillic/Greek letters, or hides invisible characters inside letters."""
    text = text or ""
    # Variation selectors belong after emoji, never after letters.
    if re.search(r"[^\W\d_][\uFE00-\uFE0F\u200b\u2060\U000E0100-\U000E01EF]", text):
        return True
    for word in re.findall(r"[^\W\d_]+", "".join(c for c in text if not _invisible(c))):
        scripts = {unicodedata.name(c, "?").split()[0] for c in word}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            return True
    return False


def defang(url):
    """Make a URL safe to print: no viewer will turn it into a link."""
    url = re.sub(r"^http", "hxxp", url or "", flags=re.I)
    head, sep, tail = url.partition("://")
    host, slash, path = tail.partition("/")
    return f"{head}{sep}{host.replace('.', '[.]')}{slash}{path}" if sep else url.replace(".", "[.]")
