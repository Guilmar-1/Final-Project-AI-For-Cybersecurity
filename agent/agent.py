"""ReAct-style agent for authorized OWASP Juice Shop security testing."""

from __future__ import annotations

import json
import re
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .llm import LLMClient, Message
from .tools import REGISTRY


class PentestAgent:
    """Autonomous ReAct agent for the configured Juice Shop target."""

    def __init__(
        self,
        llm: LLMClient,
        target_url: str,
        max_steps: int = 100,
        log_dir: Path | None = None,
    ) -> None:
        self.llm = llm
        self.target_url = target_url.rstrip("/")
        self.max_steps = max(1, int(max_steps))
        self.log_dir = Path(log_dir) if log_dir is not None else None
        self.registry = REGISTRY

        self.started_at = datetime.now(timezone.utc)
        self.steps_taken = 0
        self.tool_calls = 0
        self.tool_errors = 0
        self.findings: list[dict[str, Any]] = []
        self.observations: list[dict[str, Any]] = []
        self.tool_history: list[dict[str, Any]] = []
        self.attempted_actions: set[str] = set()
        self.final_message = "The agent stopped before producing a final assessment."
        self.stop_reason = "not_started"
        self._run_log_path: Path | None = None

        self.system_prompt = self._load_system_prompt()
        self.messages: list[Message] = [
            Message(role="system", content=self.system_prompt),
            Message(
                role="user",
                content=(
                    "Conduct an authorized, non-destructive security assessment of "
                    f"the OWASP Juice Shop instance at {self.target_url}. Start with "
                    "reconnaissance, then select focused tests based on evidence. "
                    "Use only the configured target. Record findings with reproducible "
                    "evidence, severity, impact, and remediation. Do not claim a "
                    "vulnerability is confirmed unless tool output supports it. "
                    "Continue testing useful attack surfaces before providing your "
                    "final summary."
                ),
            ),
        ]

        if self.log_dir is not None:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            timestamp = self.started_at.strftime("%Y%m%d_%H%M%S")
            self._run_log_path = self.log_dir / f"run_{timestamp}.jsonl"
            self._write_log(
                {
                    "event": "run_started",
                    "target": self.target_url,
                    "max_steps": self.max_steps,
                    "started_at": self.started_at.isoformat(),
                }
            )

    def _load_system_prompt(self) -> str:
        """Load the project prompt, with a safe fallback if it is empty."""
        prompt_path = Path(__file__).parent / "prompts" / "system.md"
        try:
            prompt = prompt_path.read_text(encoding="utf-8").strip()
        except OSError:
            prompt = ""

        if not prompt or "Your system prompt goes here" in prompt:
            prompt = (
                "You are a careful application security tester assessing an "
                "authorized OWASP Juice Shop instance. Work only against the target "
                "URL supplied by the user. Use a ReAct approach: inspect evidence, "
                "choose relevant tools, examine results, and adapt. Prefer low-impact "
                "checks. Do not perform denial-of-service, destructive, persistence, "
                "or out-of-scope tests. Never invent results. Distinguish confirmed "
                "findings from hypotheses. For each finding report title, class, "
                "severity, affected path, evidence, impact, and remediation. Use "
                "available tools for direct evidence and provide a final summary "
                "when useful assessment work is complete."
            )
        return prompt

    @staticmethod
    def _redact_text(value: str) -> str:
        """Redact JWTs, bearer credentials, and common secret assignments."""
        text = value
        text = re.sub(
            r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
            "[REDACTED_JWT]",
            text,
        )
        text = re.sub(
            r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+",
            r"\1[REDACTED]",
            text,
        )
        # Handles JSON-like and Python-like key/value strings without relying
        # on nested quote backreferences.
        text = re.sub(
            r'''(?i)(["']?(?:password|passwd|access_token|refresh_token|token|authorization|cookie|secret|api_key|apikey)["']?\s*[:=]\s*)["'][^"']*["']''',
            r'\1"[REDACTED]"',
            text,
        )
        return text

    @staticmethod
    def _redact_sensitive(value: Any) -> Any:
        """Recursively redact sensitive dictionary fields and token strings."""
        sensitive_keys = {
            "password", "passwd", "token", "access_token", "refresh_token",
            "authorization", "cookie", "set-cookie", "secret", "api_key", "apikey",
        }
        if isinstance(value, dict):
            cleaned = {}
            for key, item in value.items():
                if str(key).lower() in sensitive_keys:
                    cleaned[key] = "[REDACTED]"
                else:
                    cleaned[key] = PentestAgent._redact_sensitive(item)
            return cleaned
        if isinstance(value, list):
            return [PentestAgent._redact_sensitive(item) for item in value]
        if isinstance(value, tuple):
            return tuple(PentestAgent._redact_sensitive(item) for item in value)
        if isinstance(value, str):
            return PentestAgent._redact_text(value)
        return value

    def _write_log(self, event: dict[str, Any]) -> None:
        """Append a sanitized JSON event; logging failures do not stop the run."""
        if self._run_log_path is None:
            return
        try:
            safe_event = self._redact_sensitive(event)
            with self._run_log_path.open("a", encoding="utf-8") as log_file:
                log_file.write(json.dumps(safe_event, ensure_ascii=False, default=str) + "\n")
        except OSError:
            pass

    @staticmethod
    def _to_text(value: Any, limit: int = 12000) -> str:
        """Convert tool results into readable, bounded text for the LLM."""
        try:
            result_text = json.dumps(value, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            result_text = str(value)
        if len(result_text) > limit:
            return result_text[:limit] + " ... [result truncated]"
        return result_text

    def _compose_messages(self) -> list[Message]:
        """Bound conversation history while retaining recent tool exchanges."""
        base = self.messages[:2]
        recent = self.messages[2:]
        max_recent = 18
        if len(recent) <= max_recent:
            return base + recent

        start = len(recent) - max_recent
        while start < len(recent) and recent[start].role == "tool":
            start += 1
        old_messages = recent[:start]
        if old_messages:
            summary = self._build_progress_summary()
            checkpoint = Message(
                role="user",
                content=(
                    f"Progress checkpoint: {len(old_messages)} older messages were "
                    f"compacted. Use these facts while continuing:\n{summary}"
                ),
            )
            return base + [checkpoint] + recent[start:]
        return base + recent[-max_recent:]

    def _build_progress_summary(self) -> str:
        """Summarize durable run state for context management."""
        summary = {
            "target": self.target_url,
            "steps_taken": self.steps_taken,
            "tool_calls": self.tool_calls,
            "tool_errors": self.tool_errors,
            "tools_attempted": sorted(self.attempted_actions),
            "findings": self._redact_sensitive(self.findings),
            "recent_observations": self._redact_sensitive(self.observations[-12:]),
        }
        return self._to_text(summary, limit=10000)

    def _invoke_tool(self, tool_call: Any) -> Any:
        """Execute a registered tool and return failures as observations."""
        name = getattr(tool_call, "name", "")
        arguments = getattr(tool_call, "arguments", {})
        if not isinstance(arguments, dict):
            arguments = {}

        registered_tool = self.registry.get(name)
        if registered_tool is None:
            self.tool_errors += 1
            return {
                "error": f"Unknown tool: {name}",
                "available_tools": [item.name for item in self.registry.all()],
            }
        try:
            return registered_tool.invoke(arguments)
        except Exception as exc:
            self.tool_errors += 1
            error = {
                "error": f"{type(exc).__name__}: {exc}",
                "tool": name,
                "arguments": self._redact_sensitive(arguments),
            }
            self._write_log(
                {"event": "tool_exception", **error, "traceback": traceback.format_exc()}
            )
            return error

    def _record_tool_result(self, tool_call: Any, result: Any) -> None:
        """Save sanitized tool activity and collect structured findings."""
        name = getattr(tool_call, "name", "unknown")
        arguments = getattr(tool_call, "arguments", {})
        if not isinstance(arguments, dict):
            arguments = {}
        safe_arguments = self._redact_sensitive(arguments)
        safe_result = self._redact_sensitive(result)

        self.tool_calls += 1
        action_key = f"{name}:{json.dumps(safe_arguments, sort_keys=True, default=str)}"
        self.attempted_actions.add(action_key)
        observation = {
            "tool": name,
            "arguments": safe_arguments,
            "result": safe_result,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        self.observations.append(observation)
        self.tool_history.append(
            {
                "tool": name,
                "arguments": safe_arguments,
                "result_preview": self._to_text(safe_result, limit=2000),
            }
        )
        self._collect_findings(result, source_tool=name, source_arguments=safe_arguments)
        self._write_log({"event": "tool_result", **observation})

    def _collect_findings(
        self,
        result: Any,
        source_tool: str,
        source_arguments: dict[str, Any],
    ) -> None:
        """Collect only findings explicitly returned by a tool."""
        if not isinstance(result, dict):
            return
        candidates: list[Any] = []
        if isinstance(result.get("findings"), list):
            candidates.extend(result["findings"])
        if isinstance(result.get("finding"), dict):
            candidates.append(result["finding"])

        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            finding = self._redact_sensitive(dict(candidate))
            finding.setdefault("source_tool", source_tool)
            finding.setdefault("source_arguments", source_arguments)
            finding.setdefault("title", "Untitled security finding")
            finding.setdefault("severity", "Informational")
            finding.setdefault(
                "evidence", "The tool returned a structured finding but no evidence text."
            )
            finding.setdefault(
                "remediation", "Review the affected component and apply relevant security best practices."
            )
            fingerprint = (
                str(finding.get("title", "")).lower(),
                str(finding.get("path", "")).lower(),
                str(finding.get("evidence", "")).lower(),
            )
            existing = {
                (
                    str(item.get("title", "")).lower(),
                    str(item.get("path", "")).lower(),
                    str(item.get("evidence", "")).lower(),
                )
                for item in self.findings
            }
            if fingerprint not in existing:
                self.findings.append(finding)

    def _handle_final_message(self, response: Message) -> None:
        content = (response.content or "").strip()
        safe_content = self._redact_text(
            content or "The model ended the run without a text summary."
        )
        self.final_message = safe_content
        self.messages.append(
            Message(role="assistant", content=safe_content or "Assessment completed.")
        )

    def run(self) -> dict[str, Any]:
        """Run the ReAct loop until completion, an error, or the step limit."""
        self.stop_reason = "max_steps_reached"
        no_tool_responses = 0
        max_completion_prompts = 2

        for step_number in range(1, self.max_steps + 1):
            self.steps_taken = step_number
            try:
                response = self.llm.complete(
                    messages=self._compose_messages(),
                    tools=self.registry.openai_schemas(),
                )
            except Exception as exc:
                self.tool_errors += 1
                self.stop_reason = "llm_error"
                self.final_message = self._redact_text(
                    f"The LLM request failed: {type(exc).__name__}: {exc}"
                )
                self._write_log(
                    {"event": "llm_error", "step": step_number, "error": self.final_message}
                )
                break

            if response.tool_calls:
                no_tool_responses = 0
                self.messages.append(response)
                for tool_call in response.tool_calls:
                    result = self._invoke_tool(tool_call)
                    self._record_tool_result(tool_call, result)
                    safe_result = self._redact_sensitive(result)
                    self.messages.append(
                        Message(
                            role="tool",
                            content=self._to_text(safe_result),
                            tool_call_id=tool_call.id,
                            name=tool_call.name,
                        )
                    )
                continue

            self._handle_final_message(response)
            no_tool_responses += 1
            if no_tool_responses <= max_completion_prompts and step_number < self.max_steps:
                self.messages.append(
                    Message(
                        role="user",
                        content=(
                            "Continue the assessment rather than stopping early. Review "
                            "the progress summary below. Choose a useful, not-yet-attempted "
                            "authorized check if one remains. Do not repeat completed "
                            "checks without a reason. If no meaningful checks remain, then "
                            "provide the final report.\n\n"
                            + self._build_progress_summary()
                        ),
                    )
                )
                continue

            self.stop_reason = "model_finished"
            break

        if self.stop_reason == "max_steps_reached":
            self.final_message = (
                f"The agent reached its configured limit of {self.max_steps} steps. "
                "Review the collected observations and findings in the report."
            )

        ended_at = datetime.now(timezone.utc)
        summary = {
            "steps_taken": self.steps_taken,
            "tool_calls": self.tool_calls,
            "tool_errors": self.tool_errors,
            "findings": len(self.findings),
            "stop_reason": self.stop_reason,
            "final_message": self.final_message,
            "target": self.target_url,
            "duration_seconds": round((ended_at - self.started_at).total_seconds(), 2),
        }
        self._write_log(
            {"event": "run_finished", **summary, "ended_at": ended_at.isoformat()}
        )
        return summary

    @staticmethod
    def _clean_markdown(value: Any) -> str:
        text = str(value if value is not None else "Not provided").strip()
        text = PentestAgent._redact_text(text)
        return text.replace("\r\n", "\n") or "Not provided"

    def generate_report(self, output_path: Path) -> None:
        """Write a Markdown report using evidence collected during the run."""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        finished_at = datetime.now(timezone.utc)
        lines = [
            "# OWASP Juice Shop Security Assessment",
            "",
            f"- **Target:** `{self.target_url}`",
            f"- **Started (UTC):** {self.started_at.isoformat()}",
            f"- **Report generated (UTC):** {finished_at.isoformat()}",
            "- **Agent pattern:** ReAct (Reason + Act)",
            f"- **Steps taken:** {self.steps_taken}",
            f"- **Tool calls:** {self.tool_calls}",
            f"- **Tool errors:** {self.tool_errors}",
            f"- **Stop reason:** {self.stop_reason}",
            "",
            "## Executive summary",
            "",
            self._clean_markdown(self.final_message),
            "",
            "## Assessment coverage",
            "",
            f"- **Distinct tool actions attempted:** {len(self.attempted_actions)}",
            f"- **Structured findings collected:** {len(self.findings)}",
            "- **Note:** A check not represented in tool activity should be treated as not tested.",
            "",
            "## Findings by vulnerability class",
            "",
        ]

        if not self.findings:
            lines.extend(
                [
                    "No structured findings were returned by the tools during this run.",
                    "This does not prove that the application is free of vulnerabilities. "
                    "Review observations and perform additional focused testing as appropriate.",
                    "",
                ]
            )
        else:
            grouped: dict[str, list[dict[str, Any]]] = {}
            for finding in self.findings:
                category = str(
                    finding.get("vulnerability_class")
                    or finding.get("category")
                    or finding.get("type")
                    or "Uncategorized"
                )
                grouped.setdefault(category, []).append(finding)

            for category, category_findings in sorted(grouped.items()):
                lines.extend([f"### {self._clean_markdown(category)}", ""])
                for index, finding in enumerate(category_findings, start=1):
                    lines.extend(
                        [
                            f"#### {index}. {self._clean_markdown(finding.get('title'))}",
                            "",
                            f"- **Severity:** {self._clean_markdown(finding.get('severity'))}",
                            f"- **Affected path:** `{self._clean_markdown(finding.get('path', 'Not specified'))}`",
                            f"- **Source tool:** {self._clean_markdown(finding.get('source_tool'))}",
                            f"- **Impact:** {self._clean_markdown(finding.get('impact', 'Not provided'))}",
                            "",
                            "**Evidence**",
                            "",
                            self._clean_markdown(finding.get("evidence")),
                            "",
                            "**Remediation**",
                            "",
                            self._clean_markdown(finding.get("remediation")),
                            "",
                        ]
                    )

        lines.extend(["## Tool activity", ""])
        if self.tool_history:
            lines.extend(["| Tool | Arguments | Result preview |", "|---|---|---|"])
            for item in self.tool_history:
                tool_name = str(item.get("tool", "unknown")).replace("|", "\\|")
                args = self._to_text(item.get("arguments", {}), limit=500).replace("|", "\\|")
                preview = str(item.get("result_preview", "")).replace("|", "\\|").replace("\n", " ")
                lines.append(f"| `{tool_name}` | `{args}` | {preview[:700]} |")
        else:
            lines.append("No tools were executed.")
        lines.extend(
            [
                "",
                "## Limitations",
                "",
                "This report reflects only checks and evidence collected during this run. "
                "A tool error, an untested endpoint, or the absence of a finding is not "
                "evidence that a vulnerability does not exist. Findings should be "
                "manually validated before remediation decisions are made.",
                "",
            ]
        )
        output_path.write_text("\n".join(lines), encoding="utf-8")
