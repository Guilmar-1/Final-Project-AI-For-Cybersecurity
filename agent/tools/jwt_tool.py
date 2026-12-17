"""Offline JWT structure and claim analysis; does not authenticate or forge tokens."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

from pydantic import BaseModel, Field

from .base import tool


class JwtAnalysisParams(BaseModel):
    token: str = Field(
        ...,
        description="JWT compact token (header.payload.signature) copied from the local Juice Shop session.",
    )


def _decode_segment(segment: str) -> dict[str, Any]:
    padded = segment + ("=" * (-len(segment) % 4))
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    value = json.loads(decoded.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("JWT segment must contain a JSON object")
    return value


@tool(
    name="analyze_jwt_token",
    description=(
        "Decode and inspect a JWT locally without sending it anywhere or verifying its signature. "
        "Reports header algorithm, registered claims, expiration status, and unsafe token "
        "configuration indicators. It does not crack secrets, forge tokens, or prove that the server accepts a token."
    ),
    params=JwtAnalysisParams,
)
def analyze_jwt_token(token: str) -> dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"error": "JWT must have exactly three dot-separated segments."}

    try:
        header = _decode_segment(parts[0])
        payload = _decode_segment(parts[1])
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"error": f"Could not decode JWT: {type(exc).__name__}: {exc}"}
    except Exception as exc:
        return {"error": f"Invalid JWT encoding: {type(exc).__name__}: {exc}"}

    algorithm = str(header.get("alg", "missing"))
    now = int(time.time())
    claims: dict[str, Any] = {}
    for claim_name in ("iss", "sub", "aud", "exp", "nbf", "iat", "jti", "role"):
        if claim_name in payload:
            claims[claim_name] = payload[claim_name]

    findings: list[dict[str, Any]] = []
    if algorithm.lower() == "none":
        findings.append({
            "title": "JWT declares the unsecured 'none' algorithm",
            "vulnerability_class": "JWT Configuration",
            "severity": "High",
            "path": "JWT supplied to offline analyzer",
            "impact": "A token using alg=none has no cryptographic signature. This token alone does not prove the application accepts unsigned tokens.",
            "evidence": "Decoded JWT header contains alg=none. Signature verification behavior on the server was not tested.",
            "remediation": "Configure the server to require a fixed allowlist of signing algorithms, reject alg=none, and verify every token signature before trusting claims.",
            "confidence": "high for token property; server exploitability unverified",
        })

    if "exp" not in payload:
        findings.append({
            "title": "JWT has no expiration claim",
            "vulnerability_class": "JWT Configuration",
            "severity": "Low",
            "path": "JWT supplied to offline analyzer",
            "impact": "A token without an expiration claim may remain usable longer than intended if the application does not enforce another lifetime control.",
            "evidence": "Decoded JWT payload does not contain an exp claim.",
            "remediation": "Issue short-lived access tokens with an exp claim, validate expiration server-side, and use refresh-token rotation where appropriate.",
            "confidence": "medium",
        })
    else:
        try:
            expiration = int(payload["exp"])
            if expiration < now:
                findings.append({
                    "title": "JWT is expired",
                    "vulnerability_class": "JWT Session Management",
                    "severity": "Informational",
                    "path": "JWT supplied to offline analyzer",
                    "impact": "The token's exp claim is in the past. A correctly validating server should reject it.",
                    "evidence": f"exp={expiration}; current_unix_time={now}.",
                    "remediation": "Ensure the application validates exp and rejects expired tokens on every authenticated request.",
                    "confidence": "high for token property; server enforcement unverified",
                })
        except (TypeError, ValueError):
            findings.append({
                "title": "JWT expiration claim is not a valid timestamp",
                "vulnerability_class": "JWT Configuration",
                "severity": "Low",
                "path": "JWT supplied to offline analyzer",
                "impact": "A malformed expiration claim may cause inconsistent token validation if the server handles it incorrectly.",
                "evidence": f"The exp claim is present but is not an integer timestamp: {payload['exp']!r}.",
                "remediation": "Validate exp as a numeric timestamp and reject malformed claims rather than ignoring them.",
                "confidence": "medium",
            })

    return {
        "tool": "analyze_jwt_token",
        "signature_present": bool(parts[2]),
        "header": header,
        "claims": claims,
        "algorithm": algorithm,
        "expiration_status": (
            "missing" if "exp" not in payload else
            "expired" if isinstance(payload.get("exp"), (int, float)) and payload["exp"] < now else
            "present; server validation not tested"
        ),
        "findings": findings,
        "important_limitation": "JWT contents are only base64url-decoded. This tool does not verify the signature or establish whether Juice Shop accepts the token.",
    }
