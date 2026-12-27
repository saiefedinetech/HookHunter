"""Finds links hidden in QR codes, inside images and PDF files."""
import io

try:
    import zxingcpp
    from PIL import Image
except ImportError:  # the rest of the analysis works without it
    zxingcpp = None

MAX_PIXELS = 25_000_000


def _read(image):
    if image.width * image.height > MAX_PIXELS or min(image.size) < 40:
        return []
    if image.mode in ("RGBA", "LA", "P"):
        image = image.convert("RGBA")
        page = Image.new("RGBA", image.size, "white")
        image = Image.alpha_composite(page, image)
    codes = zxingcpp.read_barcodes(image.convert("L"), formats=zxingcpp.BarcodeFormat.QRCode)
    return [c.text.strip() for c in codes if c.text.strip().lower().startswith(("http://", "https://"))]


def links(data):
    """Web addresses found in the QR codes of one image or PDF."""
    if not zxingcpp or not data:
        return []
    found = []
    try:
        if data.startswith(b"%PDF"):
            from pypdf import PdfReader
            seen = 0
            for page in list(PdfReader(io.BytesIO(data)).pages)[:5]:
                for item in page.images:
                    seen += 1
                    if seen > 15:
                        break
                    found += _read(item.image)
        else:
            with Image.open(io.BytesIO(data)) as image:  # reads only the size first
                found += _read(image)
    except Exception:  # damaged or hostile files must not stop an analysis
        pass
    return list(dict.fromkeys(found))[:10]
