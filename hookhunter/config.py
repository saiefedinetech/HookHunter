"""Settings, all read from environment variables."""
import os


def _int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


VT_API_KEY = os.environ.get("VT_API_KEY", "").strip()
URLSCAN_API_KEY = os.environ.get("URLSCAN_API_KEY", "").strip()
ABUSECH_AUTH_KEY = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
PHISHTANK_APP_KEY = os.environ.get("PHISHTANK_APP_KEY", "").strip()
PHISHTANK_USER = os.environ.get("PHISHTANK_USER", "hookhunter").strip()

LOOKUP_TIMEOUT = _int("LOOKUP_TIMEOUT", 8)
# VirusTotal's public API allows 4 requests per minute, so one analysis uses at most 4.
MAX_VT_LOOKUPS = _int("MAX_VT_LOOKUPS", 4)
MAX_URL_LOOKUPS = _int("MAX_URL_LOOKUPS", 5)
MAX_FILE_LOOKUPS = _int("MAX_FILE_LOOKUPS", 5)

MAX_UPLOAD_MB = _int("MAX_UPLOAD_MB", 15)
DATABASE_PATH = os.environ.get("DATABASE_PATH", "instance/hookhunter.db")
GITHUB_URL = os.environ.get("GITHUB_URL", "https://github.com/saiefedinetech/HookHunter").strip()
AUTHOR_NAME = os.environ.get("AUTHOR_NAME", "Saiefedine Nefzi").strip()
LINKEDIN_URL = os.environ.get("LINKEDIN_URL", "https://www.linkedin.com/in/saiefedine-nefzi-4678a1413/").strip()
