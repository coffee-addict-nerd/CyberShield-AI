"""
engine/report_generator.py
Generates a clean, downloadable Markdown security report from an analysis result.
Defangs URLs and omits any API keys or internal credentials.
"""

from datetime import datetime, timezone


def generate_markdown_report(
    hybrid_result: dict,
    gemini_data: dict | None = None,
    submitted_text: str = "",
    submitted_filename: str = "",
    model_used: str = "",
) -> str:
    """Build a structured Markdown report string for safe download."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    level = hybrid_result.get("final_label", "UNKNOWN")
    score = hybrid_result.get("final_score", 0)
    method = hybrid_result.get("scoring_method", "N/A")

    lines = [
        "# CyberShield AI — Phishing & Scam Analysis Report",
        "",
        f"- **Analysis Date:** {timestamp}",
        f"- **Final Classification:** {level}",
        f"- **Hybrid Risk Score:** {score}/100",
        f"- **Scoring Method:** {method}",
    ]
    if model_used:
        lines.append(f"- **AI Model Used:** `{model_used}`")
    if submitted_filename:
        lines.append(f"- **Attached File:** `{submitted_filename}`")

    lines.extend(["", "---", ""])

    # Summary & Disagreement Alert
    if gemini_data and gemini_data.get("summary"):
        lines.extend(["## Executive Summary", "", gemini_data["summary"], ""])

    if hybrid_result.get("disagreement") and hybrid_result.get("disagreement_note"):
        lines.extend([f"> **Disagreement Notice:** {hybrid_result['disagreement_note']}", ""])

    # Original Content (truncated cleanly if very long)
    if submitted_text and submitted_text.strip():
        snippet = submitted_text.strip()
        if len(snippet) > 3000:
            snippet = snippet[:3000] + "\n...[truncated for report length]"
        lines.extend([
            "## Analyzed Content (Treated as Untrusted Input)",
            "",
            "```text",
            snippet,
            "```",
            "",
        ])

    # Local Rule-Based Message Indicators
    msg_indicators = hybrid_result.get("message_indicators", [])
    lines.extend(["## Local Rule-Based Message Indicators", ""])
    if msg_indicators:
        for item in msg_indicators:
            phrases = ", ".join(f"`{p}`" for p in item.get("matched_phrases", []))
            lines.append(
                f"- **{item['category']} (+{item['points']}):** {item['detail']}"
                + (f" *(Matched: {phrases})*" if phrases else "")
            )
    else:
        lines.append("- No rule-based scam keywords/patterns matched.")
    lines.append("")

    # Static URL Analysis
    url_results = hybrid_result.get("url_results", [])
    lines.extend(["## Static URL Analysis (Defanged)", ""])
    if url_results:
        for u in url_results:
            safe_url = u.get("defanged_url") or u.get("url", "")
            u_score = u.get("risk_score", 0)
            lines.append(f"### `{safe_url}` — Score: {u_score}/100")
            if not u.get("valid"):
                lines.append(f"- Error: {u.get('error', 'Invalid URL')}")
            elif u.get("indicators"):
                for ind in u["indicators"]:
                    lines.append(f"- **[{ind['severity'].upper()} +{ind['points']}] {ind['title']}:** {ind['detail']}")
            else:
                lines.append("- No suspicious structural URL indicators detected.")
            lines.append("")
    else:
        lines.extend(["- No URLs submitted or extracted.", ""])

    # Gemini AI Findings
    lines.extend(["## Gemini AI Contextual Analysis", ""])
    if gemini_data:
        lines.extend([gemini_data.get("detailed_explanation", ""), ""])

        ai_flags = gemini_data.get("suspicious_indicators", [])
        if ai_flags:
            lines.append("### AI-Identified Suspicious Indicators")
            for flag in ai_flags:
                lines.append(f"- {flag}")
            lines.append("")

        techniques = gemini_data.get("scam_techniques", [])
        if techniques:
            lines.append("### Likely Scam Techniques")
            for tech in techniques:
                lines.append(f"- {tech}")
            lines.append("")

        actions = gemini_data.get("recommended_actions", [])
        if actions:
            lines.append("## Recommended Actions")
            for idx, act in enumerate(actions, start=1):
                lines.append(f"{idx}. {act}")
            lines.append("")
    else:
        lines.extend(["- AI analysis was unavailable for this report; results reflect local rule-based checks only.", ""])

    lines.extend([
        "---",
        "",
        "## Disclaimer",
        "",
        "This report combines deterministic rule-based heuristics and generative AI analysis. "
        "Static URL checks and heuristic scores (0–100) do **not** represent calibrated probabilities "
        "and cannot conclusively prove whether a message or website is safe or malicious. "
        "Never open suspicious links or share passwords/OTPs based solely on an automated verdict.",
        "",
    ])

    return "\n".join(lines)
