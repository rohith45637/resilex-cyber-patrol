"""Local OpenCV QR decoder and optional Tesseract OCR service."""

from __future__ import annotations

import base64
import io
from pathlib import Path
import re
import shutil
from typing import Any
from urllib.parse import parse_qs, urlparse

import cv2
import numpy as np
from PIL import Image
import pytesseract

from app.config import settings

_DATA_URI_IMG_RE = re.compile(
    r"""src\s*=\s*["']data:image/(?:png|jpeg|jpg|webp|gif|bmp);base64,([A-Za-z0-9+/=\s]+)["']""",
    re.IGNORECASE,
)
_IMG_SRC_RE = re.compile(r"""<img[^>]+src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


def parse_upi_uri(raw_value: str) -> dict[str, str] | None:
    """Parse a upi://pay?... URI into normalized fields if valid."""
    text = str(raw_value or "").strip()
    if not text.lower().startswith("upi://"):
        return None
    parsed = urlparse(text)
    params = parse_qs(parsed.query, keep_blank_values=True)
    pa = (params.get("pa") or [""])[0].strip().lower()
    pn = (params.get("pn") or [""])[0].strip()
    am = (params.get("am") or [""])[0].strip()
    cu = (params.get("cu") or [""])[0].strip()
    return {
        "uri": text,
        "pa": pa,
        "pn": pn,
        "am": am,
        "cu": cu,
    }


def decode_qr_from_bytes(image_bytes: bytes) -> list[str]:
    """Decode zero or more QR payloads from PNG/JPEG image bytes using OpenCV only."""
    if not image_bytes:
        return []

    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return []

    detector = cv2.QRCodeDetector()
    found: list[str] = []

    def _collect(candidates: list[str]) -> None:
        for val in candidates:
            cleaned = str(val or "").strip()
            if cleaned and cleaned not in found:
                found.append(cleaned)

    try:
        ok, decoded_info, _points, _ = detector.detectAndDecodeMulti(img)
        if ok and decoded_info is not None:
            _collect(list(decoded_info))
    except Exception:
        pass

    if not found:
        try:
            single, _pts, _ = detector.detectAndDecode(img)
            if single:
                _collect([single])
        except Exception:
            pass

    if not found:
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        for scaled in (
            gray,
            cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC),
        ):
            _, thresh = cv2.threshold(scaled, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            try:
                ok, decoded_info, _pts, _ = detector.detectAndDecodeMulti(thresh)
                if ok and decoded_info is not None:
                    _collect(list(decoded_info))
                if not found:
                    single, _pts, _ = detector.detectAndDecode(thresh)
                    if single:
                        _collect([single])
            except Exception:
                pass
            if found:
                break

    return found


def decode_qr_from_file(image_path: Path) -> list[str]:
    """Decode QR payloads from an image file on disk."""
    if not image_path.is_file():
        return []
    return decode_qr_from_bytes(image_path.read_bytes())


def extract_ocr_text_from_bytes(
    image_bytes: bytes,
    *,
    tesseract_cmd: str | None = None,
) -> dict[str, Any]:
    """Run optional local Tesseract OCR on image bytes; degrade gracefully to 'OCR unavailable'."""
    if not image_bytes:
        return {"available": False, "status": "OCR unavailable", "text": ""}

    cmd = tesseract_cmd if tesseract_cmd is not None else shutil.which("tesseract")
    if not cmd:
        return {"available": False, "status": "OCR unavailable", "text": ""}

    prev_cmd = pytesseract.pytesseract.tesseract_cmd
    try:
        pytesseract.pytesseract.tesseract_cmd = cmd
        with Image.open(io.BytesIO(image_bytes)) as pil_img:
            text = pytesseract.image_to_string(pil_img) or ""
        return {"available": True, "status": "ok", "text": text.strip()}
    except pytesseract.TesseractNotFoundError:
        return {"available": False, "status": "OCR unavailable", "text": ""}
    except Exception:
        return {"available": False, "status": "OCR unavailable", "text": ""}
    finally:
        pytesseract.pytesseract.tesseract_cmd = prev_cmd


def _collect_local_images_from_html(html_text: str, *, is_demo_mock: bool) -> list[bytes]:
    """Collect inline base64 images and (in demo mock scans) referenced local mock-site images."""
    images: list[bytes] = []
    if not html_text:
        return images

    for b64_chunk in _DATA_URI_IMG_RE.findall(html_text):
        try:
            images.append(base64.b64decode(b64_chunk.strip(), validate=False))
        except Exception:
            continue

    if is_demo_mock:
        mock_root = settings.resolved_mock_sites_dir.resolve()
        for src in _IMG_SRC_RE.findall(html_text):
            cleaned_src = src.strip()
            if cleaned_src.startswith("/mock-sites/"):
                rel = cleaned_src[len("/mock-sites/") :].lstrip("/")
                candidate = (mock_root / rel).resolve()
                if candidate.is_relative_to(mock_root) and candidate.is_file():
                    images.append(candidate.read_bytes())

    return images


def inspect_scan_media(
    *,
    screenshot_bytes: bytes | None = None,
    html_text: str = "",
    is_demo_mock: bool = False,
    tesseract_cmd: str | None = None,
) -> dict[str, Any]:
    """Decode QR codes and optionally run Tesseract OCR on screenshot and embedded page images."""
    image_buffers: list[bytes] = []
    if screenshot_bytes:
        image_buffers.append(screenshot_bytes)
    image_buffers.extend(_collect_local_images_from_html(html_text, is_demo_mock=is_demo_mock))

    raw_qr_strings: list[str] = []
    ocr_chunks: list[str] = []
    ocr_statuses: list[str] = []

    for buf in image_buffers:
        for payload in decode_qr_from_bytes(buf):
            if payload not in raw_qr_strings:
                raw_qr_strings.append(payload)

        ocr_res = extract_ocr_text_from_bytes(buf, tesseract_cmd=tesseract_cmd)
        ocr_statuses.append(str(ocr_res["status"]))
        if ocr_res["available"] and ocr_res["text"]:
            ocr_chunks.append(str(ocr_res["text"]))

    qr_items: list[dict[str, Any]] = []
    for raw in raw_qr_strings:
        qr_items.append(
            {
                "raw": raw,
                "upi": parse_upi_uri(raw),
            }
        )

    final_ocr_status = "ok" if any(s == "ok" for s in ocr_statuses) else "OCR unavailable"
    return {
        "qr_payloads": qr_items,
        "ocr_status": final_ocr_status,
        "ocr_text": "\n".join(ocr_chunks).strip(),
    }
