"""Non-executing reflected HTML/XSS context probe for GET parameters."""

from __future__ import annotations

import html
import re
import uuid
from typing import Any

from pydantic import BaseModel, Field

from .base import tool
from .http_tool import _get_client


class XssProbeParams(BaseModel):
    path: str = Field(
        ...,
        description="Relative target path, for example /rest/products/search.",
    )
    parameter: str = Field(
        ...,
        description="Query-string parameter to test, for example q.",
    )


def _valid_path(path: str) -> bool:
    return path.startswith("/") and not path.startswith("//") and "://" not in path


@tool(
    name="probe_reflected_html_injection",
    description=(
        "Send a harmless, non-executable HTML marker through one GET query parameter and inspect "
        "whether it is reflected raw, HTML-encoded, or in a potentially dangerous HTML context. "
        "This does not execute JavaScript and reports candidates, not confirmed browser XSS."
    ),
    params=XssProbeParams,
)
def probe_reflected_html_injection(path: str, parameter: str) -> dict[str, Any]:
    if not _valid_path(path):
        return {"error": "Use a relative path beginning with /; absolute URLs are not allowed."}
    if not parameter or len(parameter) > 100:
        return {"error": "A valid query parameter name is required."}

    marker = "xssprobe" + uuid.uuid4().hex[:12]
    probe_value = f'<xss-probe data-marker="{marker}">{marker}</xss-probe>'
    try:
        response = _get_client().get(path, params={parameter: probe_value})
    except Exception as exc:
        return {"error": f"Request failed: {type(exc).__name__}: {exc}", "path": path}

    body = response.text[:50000]
    raw_reflected = probe_value in body or marker in body
    encoded_reflected = html.escape(probe_value, quote=True) in body or (
        "&lt;xss-probe" in body and marker in body
    )
    context = "not_reflected"
    snippet = ""
    if raw_reflected:
        position = body.find(marker)
        start = max(0, position - 100)
        end = min(len(body), position + len(marker) + 100)
        snippet = body[start:end]
        before = body[max(0, position - 30):position].lower()
        if "<script" in before or "javascript:" in before:
            context = "script_or_javascript_context"
        elif "<xss-probe" in body[max(0, position - 80):position + 20].lower():
            context = "raw_html_element_context"
        else:
            context = "raw_text_or_attribute_context"
    elif encoded_reflected:
        context = "html_encoded_reflection"

    findings: list[dict[str, Any]] = []
    if raw_reflected:
        findings.append({
            "title": "Potential reflected HTML injection",
            "vulnerability_class": "Cross-Site Scripting (XSS)",
            "severity": "Low",
            "path": path,
            "impact": "Unescaped reflection of attacker-controlled input may permit HTML injection. JavaScript execution was intentionally not attempted, so browser XSS is not confirmed.",
            "evidence": f"HTTP {response.status_code}; parameter={parameter}; marker={marker}; reflection_context={context}; response snippet={snippet!r}",
            "remediation": "Apply context-aware output encoding at the rendering sink. For HTML text use HTML entity encoding; for attributes use quoted-attribute encoding; avoid inserting untrusted data into script, style, or URL contexts. Add a restrictive Content Security Policy as defense in depth.",
            "confidence": "low; non-executing reflection indicator only",
        })

    return {
        "tool": "probe_reflected_html_injection",
        "path": path,
        "parameter": parameter,
        "status": response.status_code,
        "url": str(response.url),
        "raw_reflected": raw_reflected,
        "html_encoded_reflection": encoded_reflected,
        "reflection_context": context,
        "response_snippet": snippet,
        "findings": findings,
        "interpretation": (
            "Raw reflection detected; validate in a browser with a controlled test before confirming XSS."
            if raw_reflected else
            "No raw reflection detected. HTML-encoded reflection is safer for this test case but does not prove all contexts are safe."
            if encoded_reflected else
            "The unique marker was not found in the inspected response body."
        ),
    }
