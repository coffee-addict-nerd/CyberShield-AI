"""
utils/file_processor.py
Safe validation and content extraction for uploaded TXT, MD, PDF, and image files.
Never executes scripts, macros, or embedded links inside uploaded files.
"""

import io
import os

from pypdf import PdfReader

from config import (
    ALLOWED_IMAGE_EXTENSIONS,
    ALLOWED_PDF_EXTENSIONS,
    ALLOWED_TEXT_EXTENSIONS,
    MAX_FILE_SIZE_BYTES,
    MAX_FILE_SIZE_MB,
    MAX_MESSAGE_CHARS,
)

IMAGE_MIME_MAP = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}


def process_uploaded_file(uploaded_file) -> dict:
    """
    Validate an uploaded Streamlit file object and extract safe content.

    Returns a dictionary:
      - {"ok": True, "kind": "text"|"pdf"|"image", "filename": str,
         "extracted_text": str, "image_bytes": bytes|None, "image_mime": str|None,
         "warning": str}
      - {"ok": False, "error": str}
    """
    if uploaded_file is None:
        return {"ok": False, "error": "No file uploaded."}

    filename = getattr(uploaded_file, "name", "unknown")
    ext = os.path.splitext(filename)[1].lower()
    raw_bytes = uploaded_file.getvalue()
    size_bytes = len(raw_bytes)

    if size_bytes == 0:
        return {"ok": False, "error": f"'{filename}' is empty (0 bytes)."}

    if size_bytes > MAX_FILE_SIZE_BYTES:
        return {
            "ok": False,
            "error": (
                f"'{filename}' is too large ({size_bytes / (1024 * 1024):.1f} MB). "
                f"Maximum allowed size is {MAX_FILE_SIZE_MB} MB."
            ),
        }

    # --- Plain Text / Markdown ---
    if ext in ALLOWED_TEXT_EXTENSIONS:
        text = raw_bytes.decode("utf-8", errors="replace").strip()
        warning = ""
        if len(text) > MAX_MESSAGE_CHARS:
            text = text[:MAX_MESSAGE_CHARS]
            warning = f"Text was truncated to the first {MAX_MESSAGE_CHARS:,} characters for safe processing."
        return {
            "ok": True,
            "kind": "text",
            "filename": filename,
            "extracted_text": text,
            "image_bytes": None,
            "image_mime": None,
            "warning": warning,
        }

    # --- PDF (Text Extraction Only) ---
    if ext in ALLOWED_PDF_EXTENSIONS:
        try:
            reader = PdfReader(io.BytesIO(raw_bytes))
            if reader.is_encrypted:
                return {
                    "ok": False,
                    "error": f"'{filename}' is password-protected/encrypted and cannot be read safely.",
                }
            pages_text = []
            for page in reader.pages[:15]:  # Cap at 15 pages for speed on 8 GB RAM
                page_txt = page.extract_text() or ""
                if page_txt.strip():
                    pages_text.append(page_txt.strip())

            full_text = "\n\n".join(pages_text).strip()
            warning = ""
            if len(reader.pages) > 15:
                warning = f"Only the first 15 of {len(reader.pages)} pages were extracted."
            if not full_text:
                warning = (
                    "No selectable text was found in this PDF (it may be a scanned image). "
                    "Try uploading a screenshot of the page instead."
                )
            elif len(full_text) > MAX_MESSAGE_CHARS:
                full_text = full_text[:MAX_MESSAGE_CHARS]
                warning = f"PDF text was truncated to the first {MAX_MESSAGE_CHARS:,} characters."

            return {
                "ok": True,
                "kind": "pdf",
                "filename": filename,
                "extracted_text": full_text,
                "image_bytes": None,
                "image_mime": None,
                "warning": warning,
            }
        except Exception as exc:
            return {
                "ok": False,
                "error": f"Could not safely read PDF '{filename}': {exc}",
            }

    # --- Image (Passed Directly to Gemini Multimodal Input) ---
    if ext in ALLOWED_IMAGE_EXTENSIONS:
        mime = IMAGE_MIME_MAP.get(ext, "image/png")
        return {
            "ok": True,
            "kind": "image",
            "filename": filename,
            "extracted_text": "",
            "image_bytes": raw_bytes,
            "image_mime": mime,
            "warning": "",
        }

    # --- Unsupported File Type ---
    allowed = ", ".join(ALLOWED_TEXT_EXTENSIONS + ALLOWED_PDF_EXTENSIONS + ALLOWED_IMAGE_EXTENSIONS)
    return {
        "ok": False,
        "error": f"Unsupported file type '{ext or 'none'}'. Allowed types: {allowed}.",
    }
