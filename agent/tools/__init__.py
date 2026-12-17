"""Tool registry. Import this module to auto-register all reference tools."""

from .base import Tool, ToolRegistry, tool, REGISTRY
from . import http_tool, recon_tool  # noqa: F401  — register reference tools
from . import sqli_tool, jwt_tool, xss_tool  # noqa: F401  — register custom tools

__all__ = ["Tool", "ToolRegistry", "tool", "REGISTRY"]
