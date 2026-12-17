"""Low-impact, GET-only SQL injection indicator checks for local Juice Shop."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

from .base import tool
from .http_tool import _get_client


class SqlInjectionParams(BaseModel):
    path: str = Field(
        ...,
        description="Relative target path, for example /rest/products/search. Must start with /.",
    )
    parameter: str = Field(
        ...,
        description="Single query-string parameter to assess, for example q.",
    )
    baseline_value: str = Field(
        default="juice",
        description="Ordinary search value used as the baseline response.",
    )


_SQL_ERROR_PATTERNS = re.compile(
    r"(SQL syntax|SQLiteException|SequelizeDatabaseError|SQLITE_ERROR|"
    r"syntax error.*SQL|unterminated quoted string|SQLSTATE\[|mysql_fetch|"
    r"PostgreSQL.*ERROR|SQLite error)",
    re.IGNORECASE,
)


def _valid_path(path: str) -> bool:
    """Only allow relative paths so this tool cannot be redirected off-target."""
    return path.startswith("/") and not path.startswith("//") and "://" not in path


@tool(
    name="test_sql_injection_indicators",
    description=(
        "Perform a low-impact SQL injection indicator check on one GET query parameter. "
        "Compares a normal baseline with quote and boolean-condition probes, and checks "
        "for database error signatures and consistent response differences. This is "
        "not a destructive test and does not submit data-changing requests."
    ),
    params=SqlInjectionParams,
)
def test_sql_injection_indicators(
    path: str,
    parameter: str,
    baseline_value: str = "juice",
) -> dict[str, Any]:
    if not _valid_path(path):
        return {"error": "Use a relative path beginning with /; absolute URLs are not allowed."}
    if not parameter or len(parameter) > 100:
        return {"error": "A valid query parameter name is required."}

    client = _get_client()
    probes = [
        ("baseline", baseline_value),
        ("quote", "'"),
        ("boolean_true", "' OR '1'='1"),
        ("boolean_false", "' AND '1'='2"),
    ]
    responses: dict[str, dict[str, Any]] = {}

    for label, value in probes:
        try:
            response = client.get(path, params={parameter: value})
            body = response.text[:12000]
            responses[label] = {
                "status": response.status_code,
                "body": body,
                "length": len(response.text),
                "url": str(response.url),
            }
        except Exception as exc:
            return {"error": f"Request failed during {label} probe: {type(exc).__name__}: {exc}"}

    error_matches = [
        label for label, result in responses.items()
        if label != "baseline" and _SQL_ERROR_PATTERNS.search(result["body"])
    ]
    true_result = responses["boolean_true"]
    false_result = responses["boolean_false"]
    boolean_difference = (
        true_result["status"] == responses["baseline"]["status"]
        and false_result["status"] == responses["baseline"]["status"]
        and abs(true_result["length"] - false_result["length"]) > 80
    )

    findings: list[dict[str, Any]] = []
    if error_matches:
        evidence = (
            f"Database error signature detected in probe(s): {', '.join(error_matches)}. "
            f"Endpoint: {path}; parameter: {parameter}. "
            f"Probe response status codes: "
            f"{ {name: item['status'] for name, item in responses.items()} }."
        )
        findings.append({
            "title": "Database error exposed during SQL injection probe",
            "vulnerability_class": "SQL Injection",
            "severity": "High",
            "path": path,
            "impact": "An attacker may be able to alter database queries if the input is incorporated into SQL without safe parameterization. The error response is an indicator and requires manual validation.",
            "evidence": evidence,
            "remediation": "Use parameterized queries or the ORM's bound-parameter API for this input. Do not concatenate user-controlled strings into SQL. Return generic client errors and keep database diagnostics in server-side logs.",
            "confidence": "medium",
        })
    elif boolean_difference:
        evidence = (
            f"The true-condition and false-condition probes produced response lengths "
            f"of {true_result['length']} and {false_result['length']} bytes respectively, "
            f"while both returned HTTP {true_result['status']}. Baseline length: "
            f"{responses['baseline']['length']} bytes. This difference is an indicator, "
            "not proof of SQL injection."
        )
        findings.append({
            "title": "Boolean response difference during SQL injection probe",
            "vulnerability_class": "SQL Injection",
            "severity": "Medium",
            "path": path,
            "impact": "Different responses to paired boolean conditions may indicate that input affects a database query. Further validation is needed to rule out ordinary search behavior.",
            "evidence": evidence,
            "remediation": "Use parameterized queries for all user-controlled values and add regression tests for quote and boolean-condition input. Avoid exposing database errors to clients.",
            "confidence": "low",
        })

    # Keep only compact response metadata in the tool result to control LLM context.
    summary = {
        label: {key: value for key, value in result.items() if key != "body"}
        for label, result in responses.items()
    }
    return {
        "tool": "test_sql_injection_indicators",
        "path": path,
        "parameter": parameter,
        "probe_summary": summary,
        "database_error_probes": error_matches,
        "boolean_response_difference": boolean_difference,
        "findings": findings,
        "interpretation": "No strong SQL injection indicator was detected." if not findings else "Review the candidate finding and manually validate before treating it as confirmed.",
    }
