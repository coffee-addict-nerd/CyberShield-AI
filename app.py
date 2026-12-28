"""
app.py
Main Streamlit web dashboard for CyberShield.
Connects static URL checks, rule-based message pattern detection,
safe file/image processing, contextual AI analysis, hybrid scoring,
follow-up Q&A chat, and downloadable Markdown reports.
"""

import base64
import html
import os
import re
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

from config import (
    ALLOWED_IMAGE_EXTENSIONS,
    ALLOWED_PDF_EXTENSIONS,
    ALLOWED_TEXT_EXTENSIONS,
    APP_ICON,
    APP_SUBTITLE,
    APP_TITLE,
    DEFAULT_THINKING_LEVEL,
    MAX_FILE_SIZE_MB,
    MAX_MESSAGE_CHARS,
    MODEL_OPTIONS,
)
from engine.gemini_analyzer import (
    analyze_with_gemini,
    ask_followup,
    check_gemini_connection,
)
from engine.report_generator import generate_markdown_report
from engine.risk_assessor import compute_hybrid_assessment
from engine.url_analyzer import analyze_url, defang_url, extract_urls
from sample_data.samples import SAMPLE_MESSAGES
from utils.file_processor import process_uploaded_file

# --- Branding (strip trailing "AI" for display consistency) ---
BRAND_NAME = re.sub(r"\s+AI\b", "", APP_TITLE).strip() or "CyberShield"

# --- Paths & Background Auto-Detection ---
BASE_DIR = Path(__file__).resolve().parent
ASSETS_DIR = BASE_DIR / "assets"
_BG_EXTENSIONS = (
    (".jpg", "image/jpeg"),
    (".jpeg", "image/jpeg"),
    (".png", "image/png"),
    (".webp", "image/webp"),
)

# --- Reasoning Effort Options (Public Label -> Internal Level) ---
REASONING_EFFORT_LABELS: dict[str, str] = {
    "Essential": "low",
    "Moderate": "medium",
    "Advanced": "high",
}

THINKING_LEVELS_BY_MODEL: dict[str, list[str]] = {
    "gemini-helium": ["low", "medium", "high"],
    "gemini-3.5-flash-lite": ["low", "medium", "high"],
}

# --- Page Setup ---
st.set_page_config(
    page_title=f"{BRAND_NAME} — Phishing & Scam Detector",
    page_icon=APP_ICON,
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_data(show_spinner=False)
def _encode_image_data_uri(path_str: str, mime: str, _mtime: float) -> str:
    """Base64-encode a local background image (re-runs only if the file changes)."""
    encoded = base64.b64encode(Path(path_str).read_bytes()).decode("ascii")
    return f"data:{mime};base64,{encoded}"


def get_background_data_uri() -> str | None:
    """Find assets/background.(jpg|jpeg|png|webp) and return a cached data URI."""
    for ext, mime in _BG_EXTENSIONS:
        candidate = ASSETS_DIR / f"background{ext}"
        if candidate.is_file():
            try:
                return _encode_image_data_uri(
                    str(candidate), mime, candidate.stat().st_mtime
                )
            except OSError:
                return None
    return None


def inject_custom_css() -> None:
    """Apply Clean Teal & Cool Cyan Light Corporate styling and faded background."""
    bg_uri = get_background_data_uri()
    if bg_uri:
        # Softer light veil: keeps background artwork subtle while maximizing readability.
        bg_layer = (
            "background-image: linear-gradient(135deg, "
            "rgba(244, 248, 250, 0.86) 0%, "
            "rgba(236, 253, 249, 0.82) 52%, "
            "rgba(240, 249, 255, 0.88) 100%), "
            f'url("{bg_uri}");'
        )
    else:
        bg_layer = (
            "background-image: "
            "radial-gradient(circle at 86% 12%, rgba(6, 182, 212, 0.18), transparent 44%), "
            "radial-gradient(circle at 14% 88%, rgba(13, 148, 136, 0.16), transparent 48%), "
            "linear-gradient(135deg, #F4F8FA 0%, #ECFDF9 55%, #F0F9FF 100%);"
        )

    css = (
        """
    <style>
    :root {
        --bg-canvas: #F4F8FA;
        --bg-sidebar: #F8FBFC;
        --bg-card: #FFFFFF;
        --border-subtle: #DCE7EC;
        --border-strong: #B8D3DB;
        --text-primary: #0F172A;
        --text-secondary: #475569;
        --accent-teal: #0D9488;
        --accent-cyan: #06B6D4;
        --accent-gradient: linear-gradient(90deg, #06B6D4 0%, #0D9488 100%);
    }
    .stApp,
    [data-testid="stAppViewContainer"] {
        background-color: #F4F8FA;
        color: #0F172A;
        /* __BG_LAYER__ */
        background-size: cover;
        background-position: center center;
        background-repeat: no-repeat;
        background-attachment: fixed;
    }
    [data-testid="stHeader"],
    [data-testid="stMain"],
    [data-testid="stAppViewContainer"] > .main {
        background: transparent !important;
    }
    [data-testid="stSidebarCollapsedControl"] button,
    [data-testid="stExpandSidebarButton"] {
        background: rgba(255, 255, 255, 0.92);
        border: 1px solid rgba(13, 148, 136, 0.35);
        color: #0F172A;
        border-radius: 8px;
    }
    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 3rem;
        max-width: 1120px;
    }
    /* --- Sidebar Styling --- */
    [data-testid="stSidebar"] {
        background: #F8FBFC;
        border-right: 1px solid #DCE7EC;
    }
    [data-testid="stSidebarHeader"] {
        height: 2rem;
        min-height: 2rem;
        padding: 0.25rem 0.75rem 0 0.75rem;
    }
    [data-testid="stSidebarUserContent"] {
        padding-top: 0.35rem;
    }
    [data-testid="stSidebar"] [data-testid="stExpander"] {
        background: #FFFFFF;
        border: 1px solid #DCE7EC;
        border-radius: 10px;
    }
    [data-testid="stSidebar"] .stButton > button {
        background: #FFFFFF;
        border: 1px solid #DCE7EC;
        color: #0F172A;
        border-radius: 8px;
    }
    [data-testid="stSidebar"] .stButton > button:hover {
        border-color: #0D9488;
        color: #0F766E;
        background: #F0FDFA;
    }
    /* --- Inner Demo Samples inside Native Expander (distinct & compact) --- */
    div.st-key-demo_samples_box {
        border-left: 2px solid rgba(13, 148, 136, 0.38);
        padding-left: 0.55rem;
        margin-top: 0.15rem;
    }
    div.st-key-demo_samples_box .stButton > button {
        background: #F4F8FA !important;
        border: 1px solid #DCE7EC !important;
        border-radius: 7px !important;
        padding: 0.34rem 0.65rem !important;
        min-height: 2rem !important;
        color: #334155 !important;
        font-size: 0.82rem !important;
        font-weight: 500 !important;
        justify-content: flex-start !important;
        text-align: left !important;
    }
    div.st-key-demo_samples_box .stButton > button p {
        font-size: 0.82rem !important;
        font-weight: 500 !important;
        margin: 0 !important;
    }
    div.st-key-demo_samples_box .stButton > button:hover {
        background: #E6F7F5 !important;
        border-color: #0D9488 !important;
        color: #0F766E !important;
    }
    /* --- Highlighted Main Input Labels (teal/cyan left stripe) --- */
    div.st-key-msg_input label[data-testid="stWidgetLabel"],
    div.st-key-url_input label[data-testid="stWidgetLabel"],
    div[class*="st-key-uploader_"] label[data-testid="stWidgetLabel"],
    div[data-testid="stFileUploader"] label[data-testid="stWidgetLabel"] {
        border-left: 3.5px solid #06B6D4 !important;
        padding-left: 0.55rem !important;
        margin-bottom: 0.4rem !important;
    }
    div.st-key-msg_input label[data-testid="stWidgetLabel"] p,
    div.st-key-url_input label[data-testid="stWidgetLabel"] p,
    div[class*="st-key-uploader_"] label[data-testid="stWidgetLabel"] p,
    div[data-testid="stFileUploader"] label[data-testid="stWidgetLabel"] p {
        color: #0F172A !important;
        font-size: 0.96rem !important;
        font-weight: 700 !important;
        letter-spacing: -0.01em !important;
    }
    /* --- Dropzone Subtext: render strictly "Drag and drop file here" + "5 MB per file" --- */
    [data-testid="stFileUploaderDropzoneInstructions"] {
        font-size: 0 !important;
        line-height: 0 !important;
        display: flex !important;
        align-items: center !important;
        gap: 0.75rem !important;
    }
    [data-testid="stFileUploaderDropzoneInstructions"] > *:not(svg):not(:has(svg)) {
        display: none !important;
    }
    [data-testid="stFileUploaderDropzoneInstructions"] * {
        font-size: 0 !important;
        line-height: 0 !important;
    }
    [data-testid="stFileUploaderDropzoneInstructions"] svg {
        width: 1.9rem !important;
        height: 1.9rem !important;
        min-width: 1.9rem !important;
        color: #0D9488 !important;
        flex-shrink: 0 !important;
    }
    [data-testid="stFileUploaderDropzoneInstructions"]::after {
        content: "Drag and drop file here\\A __MAX_MB__ MB per file";
        white-space: pre;
        display: block;
        font-size: 0.86rem !important;
        line-height: 1.45 !important;
        color: #334155 !important;
        text-align: left !important;
    }
    [data-testid="stFileUploaderDropzone"] > small,
    [data-testid="stFileUploaderDropzone"] > span:not([data-testid]):not(:has(button)),
    [data-testid="stFileUploader"] > small,
    [data-testid="stFileUploader"] > div > small {
        display: none !important;
    }
    /* --- Hero Banner --- */
    .hero-banner {
        background: linear-gradient(135deg, #ECFDFA 0%, #F0F9FF 58%, #FFFFFF 100%);
        border: 1px solid rgba(13, 148, 136, 0.32);
        border-radius: 14px;
        padding: 1.4rem 1.65rem;
        margin-bottom: 1.35rem;
        box-shadow: 0 8px 24px rgba(13, 148, 136, 0.06);
    }
    .hero-banner h1 {
        margin: 0 0 0.25rem 0;
        font-size: 1.95rem;
        color: #0F172A;
        letter-spacing: -0.025em;
    }
    .hero-subtitle {
        margin: 0;
        color: #475569;
        font-size: 1.0rem;
        font-weight: 500;
    }
    .hero-purpose {
        margin-top: 0.8rem;
        padding: 0.72rem 1rem;
        background: rgba(255, 255, 255, 0.94);
        border: 1px solid #DCE7EC;
        border-left: 3.5px solid #06B6D4;
        border-radius: 9px;
        color: #0F172A;
        font-size: 0.93rem;
        line-height: 1.45;
    }
    .hero-chips {
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;
        margin-top: 0.72rem;
    }
    .hero-chip {
        display: inline-block;
        padding: 0.26rem 0.75rem;
        font-size: 0.8rem;
        font-weight: 500;
        color: #0F4C5C;
        background: #E6F5F4;
        border: 1px solid rgba(13, 148, 136, 0.22);
        border-radius: 999px;
    }
    /* --- Inputs & Cards --- */
    .stTextArea textarea,
    .stTextInput input {
        background: #FFFFFF !important;
        color: #0F172A !important;
        border: 1px solid #DCE7EC !important;
        border-radius: 10px !important;
        box-shadow: 0 2px 10px rgba(15, 23, 42, 0.03) !important;
    }
    .stTextArea textarea:focus,
    .stTextInput input:focus {
        border-color: #0D9488 !important;
        box-shadow: 0 0 0 3px rgba(13, 148, 136, 0.12) !important;
    }
    [data-testid="stFileUploaderDropzone"] {
        background: #FFFFFF !important;
        border: 1.5px dashed #B8D3DB !important;
        border-radius: 12px !important;
        box-shadow: 0 2px 10px rgba(15, 23, 42, 0.03) !important;
    }
    .stButton > button[kind="primary"],
    .stDownloadButton > button {
        background: linear-gradient(90deg, #06B6D4 0%, #0D9488 100%) !important;
        color: #FFFFFF !important;
        border: none !important;
        font-weight: 600 !important;
        box-shadow: 0 6px 18px rgba(13, 148, 136, 0.20) !important;
    }
    [data-testid="stMetric"] {
        background: #FFFFFF;
        border: 1px solid #DCE7EC;
        border-radius: 10px;
        padding: 0.7rem 0.9rem;
        box-shadow: 0 3px 12px rgba(15, 23, 42, 0.04);
    }
    .status-panel {
        background: #F8FBFC;
        border: 1px solid #DCE7EC;
        border-radius: 10px;
        padding: 0.55rem 0.75rem;
        margin: 0.35rem 0 0.55rem 0;
    }
    .status-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-size: 0.81rem;
        padding: 0.25rem 0;
        border-bottom: 1px solid #E2E8F0;
    }
    .status-row:last-child {
        border-bottom: none;
    }
    .status-label {
        color: #0F172A;
        font-weight: 500;
    }
    .status-value {
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
        font-weight: 600;
        white-space: nowrap;
    }
    .status-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        display: inline-block;
    }
    .verdict-card {
        border-radius: 14px;
        padding: 1.25rem 1.5rem;
        background: #FFFFFF;
        margin: 0.8rem 0 1.2rem 0;
        box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
    }
    .risk-badge {
        display: inline-block;
        padding: 0.3rem 0.85rem;
        border-radius: 999px;
        font-weight: 700;
        font-size: 0.88rem;
        letter-spacing: 0.04em;
        color: #FFFFFF;
    }
    .score-big {
        font-size: 2.3rem;
        font-weight: 800;
        margin: 0.35rem 0 0.2rem 0;
        line-height: 1.1;
    }
    .score-bar-track {
        width: 100%;
        height: 12px;
        border-radius: 999px;
        background: #E2E8F0;
        overflow: hidden;
        margin: 0.65rem 0 0.45rem 0;
    }
    .score-bar-fill {
        height: 100%;
        border-radius: 999px;
    }
    .muted-note {
        color: #64748B;
        font-size: 0.84rem;
    }
    .intel-card {
        background: #FFFFFF;
        border: 1px solid #DCE7EC;
        border-radius: 10px;
        padding: 0.85rem 1rem;
        height: 100%;
        box-shadow: 0 3px 12px rgba(15, 23, 42, 0.04);
    }
    .intel-title {
        font-size: 0.88rem;
        font-weight: 600;
        color: #0F172A;
        margin-bottom: 0.35rem;
    }
    .intel-status {
        display: inline-flex;
        align-items: center;
        gap: 0.38rem;
        font-size: 0.84rem;
        font-weight: 700;
        margin-bottom: 0.25rem;
    }
    .intel-detail {
        color: #475569;
        font-size: 0.8rem;
        line-height: 1.35;
    }
    .info-card {
        background: #FFFFFF;
        border: 1px solid #DCE7EC;
        border-radius: 10px;
        padding: 0.9rem 1.1rem;
        margin-bottom: 0.7rem;
        box-shadow: 0 2px 10px rgba(15, 23, 42, 0.03);
    }
    .tag-pill {
        display: inline-block;
        background: #E6F5F4;
        border: 1px solid rgba(13, 148, 136, 0.28);
        color: #0F766E;
        border-radius: 999px;
        padding: 0.2rem 0.7rem;
        margin: 0.15rem 0.35rem 0.15rem 0;
        font-size: 0.83rem;
        font-weight: 500;
    }
    [data-testid="stChatMessage"] {
        background: #FFFFFF;
        border: 1px solid #DCE7EC;
        border-radius: 10px;
    }
    </style>
    """
        .replace("/* __BG_LAYER__ */", bg_layer)
        .replace("__MAX_MB__", str(MAX_FILE_SIZE_MB))
    )
    st.markdown(css, unsafe_allow_html=True)


inject_custom_css()


# --- Helpers ---
def get_api_key() -> str | None:
    """Read GEMINI_API_KEY from local .env first, then Streamlit Cloud Secrets."""
    load_dotenv()
    env_key = os.getenv("GEMINI_API_KEY")
    if env_key and env_key.strip():
        return env_key.strip()
    try:
        secret_key = st.secrets.get("GEMINI_API_KEY")
        return secret_key.strip() if secret_key else None
    except Exception:
        return None


def _safe_hex_color(value: str, fallback: str = "#0D9488") -> str:
    """Allow only strict 6-digit hex colors inside inline HTML styles."""
    text = str(value or "").strip()
    return text if re.fullmatch(r"#[0-9A-Fa-f]{6}", text) else fallback


def _status_color(status_text: str) -> str:
    """Map engine status labels to consistent indicator colors."""
    normalized = (status_text or "").strip().lower()
    if normalized in {"connected", "active", "completed"}:
        return "#0D9488"
    if normalized in {"disconnected", "failed"}:
        return "#DC2626"
    return "#64748B"


def _concise_ai_error(error_kind: str) -> str:
    """Short, provider-neutral detail for the Detection Intelligence card."""
    labels = {
        "auth": "Service authentication unavailable",
        "rate_limit": "Temporary rate limit reached",
        "timeout": "Analysis request timed out",
        "network": "Could not reach analysis service",
    }
    return labels.get(error_kind, "Contextual analysis unavailable")


def _public_ai_notice(error_kind: str) -> str:
    """User-friendly notice without exposing provider or API key details."""
    messages = {
        "auth": "Contextual AI analysis is unavailable. Showing local checks only.",
        "rate_limit": "Analysis service is temporarily busy. Please try again shortly.",
        "timeout": "Contextual analysis timed out. Try again or select Essential effort.",
        "network": "Could not reach analysis service. Showing local checks only.",
    }
    return messages.get(
        error_kind,
        "Contextual AI analysis could not complete. Showing local checks only.",
    )


def _status_row_html(label: str, status_text: str) -> str:
    color = _status_color(status_text)
    safe_label = html.escape(label)
    safe_status = html.escape(status_text)
    return (
        f'<div class="status-row">'
        f'<span class="status-label">{safe_label}</span>'
        f'<span class="status-value" style="color: {color};">'
        f'<span class="status-dot" style="background: {color};"></span>{safe_status}'
        f"</span></div>"
    )


def _intel_card_html(title: str, status_text: str, detail: str) -> str:
    color = _status_color(status_text)
    safe_title = html.escape(title)
    safe_status = html.escape(status_text)
    safe_detail = html.escape(detail)
    return (
        f'<div class="intel-card" style="border-top: 3px solid {color};">'
        f'<div class="intel-title">{safe_title}</div>'
        f'<div class="intel-status" style="color: {color};">'
        f'<span class="status-dot" style="background: {color};"></span>{safe_status}'
        f"</div>"
        f'<div class="intel-detail">{safe_detail}</div>'
        f"</div>"
    )


def ensure_connection_status(api_key: str | None) -> dict:
    """Verify model reachability once per session (never stores the key)."""
    has_key = bool(api_key and api_key.strip())
    if (
        st.session_state.gemini_conn_status is None
        or st.session_state.conn_checked_has_key != has_key
    ):
        with st.spinner(f"Initializing {BRAND_NAME}..."):
            st.session_state.gemini_conn_status = check_gemini_connection(api_key)
        st.session_state.conn_checked_has_key = has_key
    return st.session_state.gemini_conn_status


def update_conn_status_from_call(ok: bool, error_kind: str = "", error_msg: str = ""):
    """Update cached model status accurately after a real request."""
    if ok:
        st.session_state.gemini_conn_status = {
            "ok": True,
            "status": "Connected",
            "error_kind": "",
            "message": "Model Connected.",
        }
    elif error_kind in {"auth", "network"}:
        st.session_state.gemini_conn_status = {
            "ok": False,
            "status": "Disconnected",
            "error_kind": error_kind,
            "message": error_msg or "Model Disconnected.",
        }


def build_url_summary_for_ai(url_results: list[dict]) -> str:
    """Format static URL analyzer findings (defanged) as context for AI analysis."""
    if not url_results:
        return ""
    lines = []
    for u in url_results:
        safe = u.get("defanged_url") or u.get("url", "")
        if not u.get("valid"):
            lines.append(f"- {safe}: invalid URL ({u.get('error', 'unknown error')})")
            continue
        lines.append(
            f"- {safe} | Static score: {u['risk_score']}/100 | Scheme: {u['scheme']}"
        )
        for ind in u.get("indicators", []):
            lines.append(
                f"  * [{ind['severity'].upper()} +{ind['points']}] {ind['title']}: {ind['detail']}"
            )
    return "\n".join(lines)


def build_followup_context(record: dict) -> str:
    """Compact summary string used as fallback if interaction chaining isn't available."""
    hybrid = record["hybrid"]
    gdata = record.get("gemini_data") or {}
    parts = [
        f"Final classification: {hybrid['final_label']} ({hybrid['final_score']}/100).",
        f"Scoring method: {hybrid['scoring_method']}.",
    ]
    if gdata.get("summary"):
        parts.append(f"Summary: {gdata['summary']}")
    if gdata.get("suspicious_indicators"):
        parts.append("Indicators: " + "; ".join(gdata["suspicious_indicators"][:6]))
    return "\n".join(parts)


def init_session_state():
    defaults = {
        "msg_input": "",
        "url_input": "",
        "uploader_key": 0,
        "analysis_record": None,
        "chat_history": [],
        "last_interaction_id": None,
        "gemini_conn_status": None,
        "conn_checked_has_key": None,
        "dev_local_only": False,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def load_sample(sample_name: str):
    """Callback to populate message & URL inputs from sample_data/samples.py."""
    sample = SAMPLE_MESSAGES[sample_name]
    st.session_state.msg_input = sample["text"]
    st.session_state.url_input = sample["url"]


init_session_state()
api_key = get_api_key()
conn_status = ensure_connection_status(api_key)
safe_title = html.escape(BRAND_NAME)
safe_subtitle = html.escape(APP_SUBTITLE)
selected_model = next(iter(MODEL_OPTIONS.values()))

# --- Sidebar ---
with st.sidebar:
    st.title(f"{APP_ICON} {BRAND_NAME}")
    st.caption(APP_SUBTITLE)
    st.divider()

    thinking_level = None
    allowed_levels = THINKING_LEVELS_BY_MODEL.get(selected_model)
    if allowed_levels:
        effort_options = [
            label
            for label, level in REASONING_EFFORT_LABELS.items()
            if level in allowed_levels
        ]
        if effort_options:
            default_level = (
                DEFAULT_THINKING_LEVEL
                if DEFAULT_THINKING_LEVEL in allowed_levels
                else "low"
            )
            default_label = next(
                (
                    label
                    for label, level in REASONING_EFFORT_LABELS.items()
                    if level == default_level
                ),
                effort_options[0],
            )
            selected_effort = st.selectbox(
                "Reasoning Effort",
                effort_options,
                index=effort_options.index(default_label),
                key=f"reasoning_effort_{selected_model}",
                help="Essential is fastest; Moderate balances speed and depth; Advanced inspects subtle scams thoroughly.",
            )
            thinking_level = REASONING_EFFORT_LABELS[selected_effort]

    if st.session_state.dev_local_only:
        st.caption("Local-only scan mode is active.")

    st.divider()
    with st.expander("Quick Demo Samples", expanded=False):
        with st.container(key="demo_samples_box"):
            for sample_title in SAMPLE_MESSAGES:
                st.button(
                    sample_title,
                    key=f"sample_{sample_title}",
                    on_click=load_sample,
                    args=(sample_title,),
                    use_container_width=True,
                )

    st.divider()
    with st.expander("Developer Settings", expanded=False):
        st.markdown("**Engine Status**")
        model_label = "Connected" if conn_status.get("ok") else "Disconnected"
        status_html = (
            '<div class="status-panel">'
            + _status_row_html("Model", model_label)
            + _status_row_html("Python Rule-Based Engine", "Active")
            + _status_row_html("URL Analysis Engine", "Active")
            + "</div>"
        )
        st.markdown(status_html, unsafe_allow_html=True)

        local_only_mode = st.checkbox(
            "Local Rule-Based Mode Only (Skip AI)",
            key="dev_local_only",
            help="Skip external AI calls and run local rule and URL checks only.",
        )

    st.caption(
        "**Privacy Notice:** Do not upload real passwords, OTPs, banking records, "
        "or sensitive personal data."
    )

# --- Header Banner ---
st.markdown(
    f"""
    <div class="hero-banner">
        <h1>{APP_ICON} {safe_title}</h1>
        <p class="hero-subtitle">{safe_subtitle}</p>
        <div class="hero-purpose">
            Paste a suspicious message, link, or screenshot to identify phishing risks and get clear next steps.
        </div>
        <div class="hero-chips">
            <span class="hero-chip">Messages & Emails</span>
            <span class="hero-chip">Safe Link Checks</span>
            <span class="hero-chip">Screenshots & Files</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# --- Input Section ---
st.subheader("Submit Suspicious Content")
col_msg, col_side = st.columns([1.45, 1.0], gap="large")

with col_msg:
    st.text_area(
        "Suspicious Message / Email / SMS / Chat",
        key="msg_input",
        height=190,
        placeholder="Paste a suspicious SMS, email, or chat message here...",
        help=f"Maximum {MAX_MESSAGE_CHARS:,} characters analyzed.",
    )

with col_side:
    st.text_input(
        "Suspicious URL",
        key="url_input",
        placeholder="e.g., http://secure-login.paypal.verify.xyz/account",
        help="Links inside messages or files are also extracted automatically and never visited.",
    )
    allowed_exts = [
        ext.lstrip(".")
        for ext in (
            ALLOWED_TEXT_EXTENSIONS + ALLOWED_PDF_EXTENSIONS + ALLOWED_IMAGE_EXTENSIONS
        )
    ]
    uploaded_file = st.file_uploader(
        "Attach File or Screenshot",
        type=allowed_exts,
        key=f"uploader_{st.session_state.uploader_key}",
        help="Supported: TXT, MD, PDF (text only), PNG, JPG, JPEG, WEBP.",
    )

analyze_clicked = st.button("Analyze Threat", type="primary", use_container_width=True)

# --- Run Analysis ---
if analyze_clicked:
    raw_message = (st.session_state.msg_input or "").strip()
    raw_url = (st.session_state.url_input or "").strip()

    file_info = None
    file_warnings = []
    if uploaded_file is not None:
        file_info = process_uploaded_file(uploaded_file)
        if not file_info["ok"]:
            st.error(file_info["error"])
            st.stop()
        if file_info.get("warning"):
            file_warnings.append(file_info["warning"])

    text_parts = []
    if raw_message:
        text_parts.append(raw_message)
    if file_info and file_info.get("extracted_text"):
        text_parts.append(
            f"[Extracted from {file_info['filename']}]\n{file_info['extracted_text']}"
        )
    combined_text = "\n\n".join(text_parts).strip()

    if len(combined_text) > MAX_MESSAGE_CHARS:
        combined_text = combined_text[:MAX_MESSAGE_CHARS]
        file_warnings.append(
            f"Combined text exceeded {MAX_MESSAGE_CHARS:,} characters and was truncated safely."
        )

    has_image = bool(file_info and file_info.get("kind") == "image")

    if not combined_text and not raw_url and not has_image:
        st.warning("Provide a message, URL, or supported file before analyzing.")
        st.stop()

    candidate_urls = []
    seen_urls = set()
    for candidate in ([raw_url] if raw_url else []) + extract_urls(combined_text):
        key = candidate.lower().strip()
        if key and key not in seen_urls:
            seen_urls.add(key)
            candidate_urls.append(candidate)

    url_results = []
    url_ok_count = 0
    url_failed_count = 0
    for candidate in candidate_urls:
        try:
            url_results.append(analyze_url(candidate))
            url_ok_count += 1
        except Exception:
            safe_u = defang_url(candidate)
            url_results.append(
                {
                    "url": safe_u,
                    "defanged_url": safe_u,
                    "valid": False,
                    "risk_score": 0,
                    "error": "Static URL inspection encountered an unexpected error.",
                    "indicators": [],
                }
            )
            url_failed_count += 1

    url_summary_text = build_url_summary_for_ai(url_results)

    gemini_data = None
    ai_notice = ""
    gemini_status = "Not Run"
    gemini_detail = "Skipped."
    interaction_id = None
    model_used = "Local rules only"

    if local_only_mode:
        gemini_status = "Not Run"
        gemini_detail = "Skipped (Local-only mode active)."
    elif not api_key:
        gemini_status = "Not Run"
        gemini_detail = "Service currently unavailable."
        ai_notice = _public_ai_notice("auth")
    else:
        ai_input_text = combined_text
        if not ai_input_text and raw_url:
            ai_input_text = (
                f"Analyze this submitted URL for phishing indicators: {defang_url(raw_url)}"
            )

        with st.spinner("Running threat analysis..."):
            ai_res = analyze_with_gemini(
                api_key=api_key,
                text_content=ai_input_text,
                url_summary=url_summary_text,
                image_bytes=file_info["image_bytes"] if has_image else None,
                image_mime=file_info["image_mime"] if has_image else None,
                model_id=selected_model,
                thinking_level=thinking_level,
            )

        if ai_res["ok"]:
            gemini_data = ai_res["data"]
            interaction_id = ai_res.get("interaction_id")
            model_used = ai_res.get("model", selected_model)
            gemini_status = "Completed"
            gemini_detail = f"Contextual review complete · Score: {gemini_data['risk_score']}/100"
            update_conn_status_from_call(ok=True)
        else:
            err_kind = ai_res.get("error_kind", "other")
            ai_notice = _public_ai_notice(err_kind)
            gemini_status = "Failed"
            gemini_detail = _concise_ai_error(err_kind)
            update_conn_status_from_call(
                ok=False, error_kind=err_kind, error_msg=ai_res["error"]
            )

    try:
        hybrid = compute_hybrid_assessment(
            message_text=combined_text,
            url_results=url_results,
            gemini_data=gemini_data,
        )
    except Exception:
        st.error("The risk assessment engine encountered an unexpected error.")
        st.stop()

    if combined_text:
        rule_count = len(hybrid.get("message_indicators", []))
        python_status = "Completed"
        python_detail = (
            f"{rule_count} rule trigger(s) · Pattern score: {hybrid['message_pattern_score']}/100"
        )
    else:
        python_status = "Not Run"
        python_detail = "No text submitted for pattern checks."

    if not candidate_urls:
        url_status = "Not Applicable"
        url_detail = "No URLs submitted or extracted."
    elif url_ok_count == 0 and url_failed_count > 0:
        url_status = "Failed"
        url_detail = f"{url_failed_count} URL check(s) failed."
    elif url_failed_count > 0:
        url_status = "Completed"
        url_detail = (
            f"{url_ok_count} inspected, {url_failed_count} failed · "
            f"Score: {hybrid['url_score']}/100"
        )
    else:
        url_status = "Completed"
        url_detail = f"{url_ok_count} URL(s) inspected · Static score: {hybrid['url_score']}/100"

    report_md = generate_markdown_report(
        hybrid_result=hybrid,
        gemini_data=gemini_data,
        submitted_text=combined_text or (defang_url(raw_url) if raw_url else ""),
        submitted_filename=file_info["filename"] if file_info else "",
        model_used=model_used,
    )

    st.session_state.analysis_record = {
        "hybrid": hybrid,
        "gemini_data": gemini_data,
        "ai_notice": ai_notice,
        "detection_status": {
            "python": (python_status, python_detail),
            "url": (url_status, url_detail),
            "gemini": (gemini_status, gemini_detail),
        },
        "warnings": file_warnings,
        "filename": file_info["filename"] if file_info else "",
        "is_image": has_image,
        "image_bytes": file_info["image_bytes"] if has_image else None,
        "model_used": model_used,
        "report_md": report_md,
    }
    st.session_state.chat_history = []
    st.session_state.last_interaction_id = interaction_id
    st.rerun()

# --- Results Dashboard ---
record = st.session_state.analysis_record
if record:
    st.divider()
    st.subheader("Analysis Results")

    for warn in record.get("warnings", []):
        st.info(warn)
    if record.get("ai_notice"):
        st.warning(record["ai_notice"])

    hybrid = record["hybrid"]
    gdata = record.get("gemini_data")
    color = _safe_hex_color(hybrid["final_color"])
    score = int(hybrid["final_score"])
    safe_label = html.escape(hybrid["final_label"])
    safe_method = html.escape(hybrid["scoring_method"])
    safe_summary = html.escape(
        gdata["summary"]
        if gdata and gdata.get("summary")
        else "Local analysis completed using rule-based pattern and URL checks."
    )
    engine_attribution = (
        "Multi-layer threat analysis"
        if gdata
        else "Local pattern and URL checks only"
    )

    st.markdown(
        f"""
        <div class="verdict-card" style="border: 1px solid {color}; border-left: 8px solid {color};">
            <span class="risk-badge" style="background: {color};">{safe_label}</span>
            <div class="score-big" style="color: {color};">{score} <span style="font-size: 1.15rem; color: #64748B;">/ 100</span></div>
            <div class="score-bar-track">
                <div class="score-bar-fill" style="width: {max(0, min(100, score))}%; background: {color};"></div>
            </div>
            <p style="margin: 0.45rem 0 0.35rem 0; font-size: 1.0rem; color: #0F172A;">{safe_summary}</p>
            <div class="muted-note">{safe_method} · {html.escape(engine_attribution)} · Heuristic score (not a calibrated probability)</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if hybrid.get("disagreement") and hybrid.get("disagreement_note"):
        st.warning(
            f"**Detection Disagreement** — Rule-Based Score: "
            f"**{hybrid['local_score']}/100** vs. Contextual AI Score: "
            f"**{hybrid['ai_score']}/100**. {hybrid['disagreement_note']}"
        )

    if gdata and gdata.get("prompt_injection_detected"):
        st.warning(
            "**Prompt-Injection Attempt Detected:** Instructions attempting to override "
            "the analyzer were ignored."
        )

    det_status = record.get("detection_status", {})
    if det_status:
        st.markdown("#### Detection Intelligence")
        d1, d2, d3 = st.columns(3)
        py_st, py_det = det_status.get("python", ("Not Run", "Not executed."))
        url_st, url_det = det_status.get("url", ("Not Applicable", "No URLs submitted."))
        ai_st, ai_det = det_status.get("gemini", ("Not Run", "Not executed."))
        with d1:
            st.markdown(
                _intel_card_html("Pattern Rule Analysis", py_st, py_det),
                unsafe_allow_html=True,
            )
        with d2:
            st.markdown(
                _intel_card_html("URL Inspection", url_st, url_det),
                unsafe_allow_html=True,
            )
        with d3:
            st.markdown(
                _intel_card_html("Contextual AI Analysis", ai_st, ai_det),
                unsafe_allow_html=True,
            )
        st.write("")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Final Risk Score", f"{hybrid['final_score']}/100")
    m2.metric("Rules & URL Combined", f"{hybrid['local_score']}/100")
    m3.metric("Peak Static Signal", f"{max(hybrid['url_score'], hybrid['message_pattern_score'])}/100")
    m4.metric("Contextual AI", f"{hybrid['ai_score']}/100" if hybrid["ai_score"] is not None else "N/A")

    tab_ai, tab_local, tab_urls, tab_actions = st.tabs(
        [
            "AI Findings",
            "Rule-Based Indicators",
            "URL Inspection Report",
            "Recommended Actions",
        ]
    )

    with tab_ai:
        if gdata:
            st.markdown("#### Detailed Analysis")
            st.write(gdata.get("detailed_explanation", "No detailed explanation returned."))

            ai_indicators = gdata.get("suspicious_indicators", [])
            if ai_indicators:
                st.markdown("#### Contextual Suspicious Indicators")
                for ind in ai_indicators:
                    st.markdown(f"- {ind}")

            techniques = gdata.get("scam_techniques", [])
            if techniques:
                st.markdown("#### Possible Scam Techniques")
                pills_html = "".join(
                    f'<span class="tag-pill">{html.escape(str(t))}</span>' for t in techniques
                )
                st.markdown(pills_html, unsafe_allow_html=True)
        else:
            st.info(
                "Contextual AI analysis did not run. Review Rule-Based Indicators "
                "and URL Inspection Report."
            )

        if record.get("is_image") and record.get("image_bytes"):
            with st.expander(f"Preview Attached Image ({record['filename']})"):
                st.image(record["image_bytes"], width=480)

    with tab_local:
        st.caption("Deterministic local checks against known scam patterns.")
        msg_inds = hybrid.get("message_indicators", [])
        if msg_inds:
            for item in msg_inds:
                safe_cat = html.escape(item["category"])
                safe_det = html.escape(item["detail"])
                phrases = ", ".join(f"`{p}`" for p in item.get("matched_phrases", []))
                st.markdown(
                    f"""
                    <div class="info-card">
                        <strong>{safe_cat}</strong>
                        <span style="color:#D97706;">(+{item['points']} pts)</span><br/>
                        <span style="color:#334155;">{safe_det}</span>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                if phrases:
                    st.caption(f"Matched phrases: {phrases}")
        elif det_status.get("python", ("", ""))[0] == "Not Run":
            st.info("No message text was submitted for pattern checking.")
        else:
            st.success("No scam pattern rules triggered on the message text.")

    with tab_urls:
        url_results = hybrid.get("url_results", [])
        if url_results:
            for u in url_results:
                safe_defanged = u.get("defanged_url") or u.get("url", "")
                st.markdown(f"#### `{safe_defanged}` — Score: **{u['risk_score']}/100**")
                if not u.get("valid"):
                    st.error(u.get("error", "Invalid URL."))
                    continue
                st.caption(
                    f"Scheme: `{u['scheme'].upper()}` · Host: `{u['hostname']}` · {u.get('https_note', '')}"
                )
                if u.get("indicators"):
                    for ind in u["indicators"]:
                        st.markdown(
                            f"- **[{ind['severity'].upper()} +{ind['points']}] {ind['title']}:** {ind['detail']}"
                        )
                else:
                    st.success("No structural red flags detected by static URL checks.")
                st.divider()
            st.caption(
                "Links are defanged (`hxxp` / `[.]`) and never visited. "
                "Static analysis cannot guarantee a link is safe or malicious."
            )
        else:
            st.info("No URLs were submitted or detected.")

    with tab_actions:
        if gdata and gdata.get("recommended_actions"):
            for idx, action in enumerate(gdata["recommended_actions"], start=1):
                st.markdown(f"**{idx}.** {action}")
        else:
            st.markdown(
                "**1.** Do not click links, scan QR codes, or open unexpected attachments.\n"
                "**2.** Verify the sender through an official app or phone number.\n"
                "**3.** Never share passwords, PINs, OTPs, or advance payments."
            )

    st.download_button(
        label="Download Security Report (.md)",
        data=record["report_md"],
        file_name="cybershield_report.md",
        mime="text/markdown",
        key="download_md_report",
        on_click="ignore",
        use_container_width=True,
    )
    st.caption(hybrid["disclaimer"])

    # --- Follow-Up Chat Section ---
    st.divider()
    st.subheader("Follow-Up Security Chat")
    if local_only_mode or not api_key:
        st.info(
            "Disable Local Rule-Based Mode inside Developer Settings to enable follow-up questions."
        )
    else:
        for turn in st.session_state.chat_history:
            with st.chat_message(turn["role"]):
                st.markdown(turn["content"])

        with st.form("followup_form", clear_on_submit=True):
            followup_q = st.text_input(
                "Ask a follow-up question:",
                placeholder="e.g., What should I do if I already clicked the link?",
            )
            ask_btn = st.form_submit_button(f"Ask {BRAND_NAME}")

        if ask_btn and followup_q.strip():
            st.session_state.chat_history.append(
                {"role": "user", "content": followup_q.strip()}
            )
            with st.spinner("Thinking..."):
                reply = ask_followup(
                    api_key=api_key,
                    question=followup_q.strip(),
                    previous_interaction_id=st.session_state.last_interaction_id,
                    context_summary=build_followup_context(record),
                    model_id=selected_model,
                )
            if reply["ok"]:
                st.session_state.chat_history.append(
                    {"role": "assistant", "content": reply["text"]}
                )
                if reply.get("interaction_id"):
                    st.session_state.last_interaction_id = reply["interaction_id"]
                update_conn_status_from_call(ok=True)
            else:
                public_err = _public_ai_notice(reply.get("error_kind", "other"))
                st.session_state.chat_history.append(
                    {"role": "assistant", "content": f"Notice: {public_err}"}
                )
                update_conn_status_from_call(
                    ok=False,
                    error_kind=reply.get("error_kind", "other"),
                    error_msg=reply["error"],
                )
            st.rerun()
