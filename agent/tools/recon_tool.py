"""Endpoint discovery tool for the authorized Juice Shop target."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from pydantic import BaseModel, Field

from .base import tool
from .http_tool import _get_client


class ReconParams(BaseModel):
    path: str = Field(
        default="/",
        description="Starting path to scan, usually '/' for the SPA entry point.",
    )


@tool(
    description=(
        "Discover same-origin links, forms, JavaScript files, and API paths "
        "from the configured target. Use early during reconnaissance."
    ),
    params=ReconParams,
)
def recon_endpoints(path: str = "/") -> dict[str, Any]:
    client = _get_client()
    base_url = str(client.base_url)
    target_origin = urlparse(base_url)

    if not path.startswith("/"):
        path = "/" + path

    page_url = urljoin(base_url, path)
    parsed_page = urlparse(page_url)
    if (
        parsed_page.scheme not in ("http", "https")
        or parsed_page.netloc != target_origin.netloc
    ):
        return {"error": "The requested path is outside the configured target."}

    try:
        page = client.get(page_url)
        page.raise_for_status()
    except Exception as exc:
        return {"error": f"Failed to fetch {path}: {type(exc).__name__}: {exc}"}

    html = page.text[:2_000_000]
    soup = BeautifulSoup(html, "html.parser")
    links: set[str] = set()
    scripts: list[str] = []
    forms: list[dict[str, Any]] = []
    api_paths: set[str] = set()

    def is_same_origin(url: str) -> bool:
        parsed = urlparse(url)
        return (
            parsed.scheme in ("http", "https")
            and parsed.netloc == target_origin.netloc
        )

    for anchor in soup.find_all("a", href=True):
        absolute_url = urljoin(page_url, str(anchor["href"]).strip())
        if is_same_origin(absolute_url):
            links.add(urlparse(absolute_url).path)

    for form in soup.find_all("form"):
        action_url = urljoin(page_url, form.get("action") or "/")
        if not is_same_origin(action_url):
            continue
        inputs = []
        for field in form.find_all(["input", "textarea", "select", "button"]):
            inputs.append(
                {
                    "name": field.get("name"),
                    "type": field.get("type") or field.name,
                }
            )
        forms.append(
            {
                "action": urlparse(action_url).path,
                "method": (form.get("method") or "GET").upper(),
                "inputs": inputs,
            }
        )

    for script in soup.find_all("script", src=True):
        script_url = urljoin(page_url, str(script["src"]))
        if is_same_origin(script_url) and script_url not in scripts:
            scripts.append(script_url)

    api_pattern = re.compile(r"[\"'`](?P<path>/(?:api|rest)/[A-Za-z0-9_./{}:$-]+)")
    route_pattern = re.compile(
        r"[\"'`](?P<path>/(?:login|register|profile|search|basket|checkout|"
        r"administration|account)(?:/[A-Za-z0-9_./-]+)?)['\"`]",
        re.IGNORECASE,
    )

    def extract_paths(source: str) -> None:
        api_paths.update(match.group("path") for match in api_pattern.finditer(source))
        api_paths.update(match.group("path") for match in route_pattern.finditer(source))

    extract_paths(html)
    scripts_checked = 0
    script_errors = 0
    for script_url in scripts[:15]:
        try:
            response = client.get(script_url)
            response.raise_for_status()
            extract_paths(response.text[:2_000_000])
            scripts_checked += 1
        except Exception:
            script_errors += 1

    return {
        "page": path,
        "links": sorted(links),
        "forms": forms,
        "scripts": [urlparse(item).path for item in scripts],
        "api_paths": sorted(api_paths),
        "scripts_checked": scripts_checked,
        "script_errors": script_errors,
        "notes": [
            "Only same-origin links and scripts were included.",
            "API paths are discovered from static HTML and JavaScript text.",
            "Discovered paths are candidates and have not necessarily been tested.",
        ],
    }
