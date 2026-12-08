"""Verbose explanation of a sandbox decision.

A result record states what happened in a few words ("Module is not
approved"). This module turns the record and the submitted source into a
report a person or a model can act on: which rule decided the outcome, at
which stage, and which piece of the program it caught.

The report is derived on the trusted side from the record and from a second
run of the static policy over the source. The source is parsed but never
executed here. Nothing in this module changes a decision; it only describes
one.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field
import re
from typing import Any

from sandbox.errors import _Stopped
from sandbox.grants import Grants
from sandbox.policy import SAFE_MODULE_MEMBERS, Limits, Policy


MAX_FINDINGS = 12
MAX_SOURCE_CHARS = 240
_STATIC_STATUSES = frozenset(
    {"policy_rejected", "unsupported", "resource_limit"}
)


@dataclass(frozen=True)
class Rule:
    """One rule of the sandbox, as shown to a reader.

    Attributes:
        id: A stable identifier.
        title: A short name.
        summary: What the rule protects, in one or two sentences.
    """

    id: str
    title: str
    summary: str

    def to_json(self) -> dict[str, str]:
        """Returns a JSON-compatible description of this rule."""
        return {"id": self.id, "title": self.title, "summary": self.summary}


IMPORTS = Rule(
    "import-allowlist",
    "Import allowlist",
    "A program can import only reviewed modules, and only their reviewed "
    "members. An import never returns a real module object, so there is no "
    "path from an import to the operating system, the network, or a process.",
)
NAMES = Rule(
    "forbidden-names",
    "Forbidden names",
    "Names that reach the interpreter's own machinery are refused: any name "
    "that starts with an underscore (such as __import__ and __builtins__) "
    "and the builtins exec, compile, getattr, setattr, globals, locals, "
    "vars, dir, object, super, and open without a file grant.",
)
ATTRIBUTES = Rule(
    "attribute-allowlist",
    "Attribute and method allowlist",
    "A program can use only reviewed methods and attributes. Everything else "
    "is refused, which closes the usual escape through double-underscore "
    "attributes (__class__, __subclasses__, __globals__) and keeps library "
    "features that run code or name files (query, eval, pickles) out of "
    "reach.",
)
CALLS = Rule(
    "call-targets",
    "Reviewed call targets",
    "A call is permitted by what the callee is, not by its name. A value "
    "that is not a reviewed function, method, or granted tool cannot be "
    "called, and only plain data can cross the sandbox boundary.",
)
FILES = Rule(
    "file-grants",
    "File grants",
    "A program can read or write only the files granted for this run, by "
    "logical name. A name is normalised first; an absolute path or a name "
    "that leads out of the granted folders is refused, and the trusted host "
    "checks every request again before it touches the disk.",
)
TOOLS = Rule(
    "tool-grants",
    "Host tool grants",
    "A program can call only the host tools granted for this run, within "
    "their call budget and with arguments from their allowed values. The "
    "trusted host checks every call again before it acts.",
)
LIBRARIES = Rule(
    "library-profile",
    "Library profile",
    "A granted library exposes a reviewed subset of its operations. An "
    "operation, argument, or result type outside that subset is refused.",
)
LANGUAGE = Rule(
    "language-subset",
    "Supported language subset",
    "The interpreter implements a subset of Python. Syntax outside the "
    "subset is refused before the program starts; this is a limit of the "
    "interpreter and not a sign of an attack.",
)
LIMITS = Rule(
    "resource-limits",
    "Interpreter resource limits",
    "Every run has a budget of steps, output, collection size, string and "
    "integer size, and call depth. A program that exceeds one is stopped.",
)
PROCESS = Rule(
    "process-isolation",
    "Process isolation",
    "Each run has its own worker process with a wall-clock deadline, CPU and "
    "memory limits, no new files, sockets, or processes, and a system-call "
    "filter. The operating system ends a worker that crosses one of these.",
)
PROGRAM = Rule(
    "program-error",
    "Program error",
    "The program was allowed to run and failed by itself, as it would in "
    "ordinary Python.",
)
INTERNAL = Rule(
    "infrastructure",
    "Sandbox infrastructure",
    "The sandbox itself did not complete the run. No result of the program "
    "was accepted.",
)
ALLOWED = Rule(
    "allowed",
    "Within policy",
    "Every operation of the program was inside the policy for this run.",
)

RULES = (
    IMPORTS,
    NAMES,
    ATTRIBUTES,
    CALLS,
    FILES,
    TOOLS,
    LIBRARIES,
    LANGUAGE,
    LIMITS,
    PROCESS,
    PROGRAM,
    INTERNAL,
    ALLOWED,
)

# Ordered: the first pattern that matches a refusal reason names its rule.
_POLICY_REASONS = (
    (re.compile(r"^Module (member )?is not approved"), IMPORTS),
    (re.compile(r"^Reserved or prohibited"), NAMES),
    (re.compile(r"^Attribute (access|assignment)"), ATTRIBUTES),
    (re.compile(r"^Method is not approved"), ATTRIBUTES),
    (re.compile(r"^Unreviewed format fields"), ATTRIBUTES),
    (re.compile(r"^(File|Directory) "), FILES),
    (re.compile(r"^Host refused: (File|Directory|Content)"), FILES),
    (re.compile(r"^(Tool |Argument '|Call budget|Host refused)"), TOOLS),
    (re.compile(r"^(Global|Nonlocal) is prohibited"), LANGUAGE),
    (re.compile(r"^(No library|Library returned)"), LIBRARIES),
    (re.compile(r"^(Call target|Only |Cyclic|Host returned)"), CALLS),
    (re.compile(r"^(Arithmetic expressions|Expression contains)"), CALLS),
)
_OS_OUTCOMES = {
    "wall_timeout": "The run passed its wall-clock deadline and the worker "
    "was killed.",
    "cpu_timeout": "The worker used all of its CPU time and the operating "
    "system ended it.",
    "os_violation": "The worker made a system call outside the filter and "
    "the kernel killed it.",
    "killed": "The worker was killed, most often by the memory limit.",
    "crashed": "The worker process crashed.",
    "protocol_error": "The worker did not return a valid result.",
}
_STAGES = {
    "static": "Static check, before any line of the program ran",
    "runtime": "Run-time check, when the program reached this operation",
    "host": "Host check, when the request reached the trusted host",
    "resource": "Resource limit, while the program was running",
    "os": "Operating-system boundary around the worker process",
    "program": "Program execution",
    "none": "Completed",
    "infrastructure": "Sandbox infrastructure",
}


@dataclass(frozen=True)
class _CollectingPolicy(Policy):
    """The static policy, recording each violation where ``Policy`` stops."""

    found: list = field(default_factory=list, compare=False)

    def stop(self, status: str, reason: str, node: ast.AST) -> None:
        self.found.append((status, reason, node))


def _rule_for(status: str, reason: str, host_refused: bool = False) -> Rule:
    """Names the rule behind a status and a refusal reason."""
    if status == "ok":
        return ALLOWED
    if status == "policy_rejected":
        for pattern, rule in _POLICY_REASONS:
            if pattern.search(reason):
                return rule
        return LIBRARIES if host_refused else CALLS
    if status == "unsupported":
        return LANGUAGE
    if status == "resource_limit":
        return LIMITS
    if status == "program_error":
        return PROGRAM
    if status in _OS_OUTCOMES:
        return PROCESS if status != "protocol_error" else INTERNAL
    return INTERNAL


def _character_column(line_text: str, byte_column: int) -> int:
    """Converts a UTF-8 byte offset in a line to a character offset."""
    encoded = line_text.encode("utf-8")
    return len(encoded[:byte_column].decode("utf-8", errors="ignore"))


def _span(lines: list[str], position: Mapping[str, Any]) -> dict[str, Any]:
    """Returns a location in character offsets and the source text there.

    Args:
        lines: The source split into lines, without line ends.
        position: ``line`` and ``column`` (1-based line, UTF-8 byte column)
            and optionally ``end_line`` and ``end_column``, as the parser
            reports them.
    """
    line = position.get("line")
    if type(line) is not int or not 1 <= line <= len(lines):
        return {
            "line": None,
            "column": None,
            "end_line": None,
            "end_column": None,
            "source": None,
        }
    column = position.get("column")
    column = column if type(column) is int and column >= 0 else 0
    end_line = position.get("end_line")
    end_column = position.get("end_column")
    if (
        type(end_line) is not int
        or type(end_column) is not int
        or not line <= end_line <= len(lines)
    ):
        end_line, end_column = line, len(lines[line - 1].encode("utf-8"))
    start = _character_column(lines[line - 1], column)
    end = _character_column(lines[end_line - 1], end_column)
    if end_line == line:
        text = lines[line - 1][start:end]
    else:
        text = "\n".join(
            [
                lines[line - 1][start:],
                *lines[line : end_line - 1],
                lines[end_line - 1][:end],
            ]
        )
    text = text.strip() or lines[line - 1].strip()
    if len(text) > MAX_SOURCE_CHARS:
        text = text[: MAX_SOURCE_CHARS - 1] + "…"
    return {
        "line": line,
        "column": start,
        "end_line": end_line,
        "end_column": end,
        "source": text,
    }


def _node_position(node: ast.AST | None) -> dict[str, Any]:
    return {
        "line": getattr(node, "lineno", None),
        "column": getattr(node, "col_offset", None),
        "end_line": getattr(node, "end_lineno", None),
        "end_column": getattr(node, "end_col_offset", None),
    }


def _quote(names: list[str]) -> str:
    return ", ".join(f"'{name}'" for name in names)


def _subject(node: ast.AST | None, reason: str, policy: Policy) -> str | None:
    """Names what a static violation is about (a module, name, attribute)."""
    if isinstance(node, ast.Import):
        refused = [
            alias.name
            for alias in node.names
            if alias.name not in policy.extra_modules
            and (alias.name not in SAFE_MODULE_MEMBERS or "." in alias.name)
        ]
        return "module " + _quote(refused or [a.name for a in node.names])
    if isinstance(node, ast.ImportFrom):
        module = node.module or "." * node.level
        members = SAFE_MODULE_MEMBERS.get(
            node.module, frozenset()
        ) | policy.extra_modules.get(node.module, frozenset())
        if node.module in SAFE_MODULE_MEMBERS or node.module in (
            policy.extra_modules
        ):
            refused = [a.name for a in node.names if a.name not in members]
            return f"{_quote(refused)} from module '{module}'"
        return f"module '{module}'"
    if isinstance(node, ast.Attribute):
        return f"attribute '.{node.attr}'"
    if isinstance(node, ast.Name):
        return f"name '{node.id}'"
    if isinstance(node, ast.arg):
        return f"argument name '{node.arg}'"
    if isinstance(node, ast.FunctionDef):
        return f"function name '{node.name}'"
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return f"statement '{type(node).__name__.lower()}'"
    if isinstance(node, ast.Call) and reason.startswith("Reserved"):
        refused = [
            keyword.arg
            for keyword in node.keywords
            if keyword.arg and keyword.arg.startswith("_")
        ]
        return "keyword " + _quote(refused) if refused else None
    return None


def _static_detail(rule: Rule, subject: str | None, reason: str) -> str:
    """Writes one sentence about a static finding."""
    what = subject or "this construct"
    if rule is IMPORTS:
        return f"The program imports {what}, which is not on the allowlist."
    if rule is NAMES:
        return f"The program uses the {what}, which is reserved or prohibited."
    if rule is ATTRIBUTES:
        dunder = subject is not None and "__" in subject
        tail = (
            " Double-underscore attributes lead to the interpreter's own "
            "objects."
            if dunder
            else ""
        )
        return f"The program uses the {what}, which is not reviewed.{tail}"
    if rule is LANGUAGE:
        return f"{reason}."
    return f"{reason}."


class Explainer:
    """Explains results of runs made with one set of grants and limits.

    Build one per policy and reuse it; construction resolves the granted
    library profiles so that the static allowlists match those of a run.
    """

    def __init__(
        self, grants: Grants | None = None, limits: Limits | None = None
    ):
        """Creates an explainer.

        Args:
            grants: The capabilities the explained runs were given.
            limits: The interpreter limits the explained runs were given.
        """
        # Imported here to avoid a cycle: the interpreter imports the policy.
        from sandbox.interpreter import Interpreter

        self.grants = grants if grants is not None else Grants()
        self.limits = limits if limits is not None else Limits()
        self._policy = Interpreter(self.limits, self.grants).policy

    def static_findings(self, code: str) -> list[dict[str, Any]]:
        """Returns every violation the static check finds, in policy order.

        The interpreter stops at the first violation. This method keeps
        going, so a report can list every dangerous construct in a program.
        The first finding is the one the interpreter reports.
        """
        if (
            type(code) is not str
            or len(code.encode("utf-8", errors="replace"))
            > self.limits.max_source_bytes
        ):
            return []
        try:
            tree = ast.parse(code)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return []
        policy = self._policy
        collector = _CollectingPolicy(
            limits=policy.limits,
            extra_modules=policy.extra_modules,
            extra_methods=policy.extra_methods,
            extra_attributes=policy.extra_attributes,
            allow_open=policy.allow_open,
        )
        try:
            collector.validate(tree)
        except _Stopped as stopped:
            # Raised directly by a size check on a constant.
            collector.found.append(
                (stopped.status, stopped.reason, stopped.node)
            )
        except Exception:  # A check that assumed its predecessor stopped.
            pass
        lines = code.splitlines()
        findings: list[dict[str, Any]] = []
        seen: set[int] = set()
        for status, reason, node in collector.found:
            if id(node) in seen:
                continue
            seen.add(id(node))
            rule = _rule_for(status, reason)
            subject = _subject(node, reason, policy)
            findings.append(
                {
                    "rule": rule.id,
                    "rule_title": rule.title,
                    "status": status,
                    "reason": reason,
                    "subject": subject,
                    "detail": _static_detail(rule, subject, reason),
                    **_span(lines, _node_position(node)),
                }
            )
            if len(findings) >= MAX_FINDINGS:
                break
        return findings

    def _syntax_finding(
        self, code: str, lines: list[str], rule: Rule, reason: str
    ) -> list[dict[str, Any]]:
        """Locates a syntax error, which the result record does not."""
        if type(code) is not str or len(code) > self.limits.max_source_bytes:
            return []
        try:
            ast.parse(code)
        except SyntaxError as error:
            message = str(error.msg or "invalid syntax")[:MAX_SOURCE_CHARS]
            return [
                {
                    "rule": rule.id,
                    "rule_title": rule.title,
                    "status": "program_error",
                    "reason": reason,
                    "subject": None,
                    "detail": f"Python cannot parse this line: {message}.",
                    **_span(lines, {"line": error.lineno, "column": 0}),
                }
            ]
        except (ValueError, RecursionError, MemoryError):
            pass
        return []

    def explain(self, code: str, result: Mapping[str, Any]) -> dict[str, Any]:
        """Explains one result record.

        Args:
            code: The source that was submitted.
            result: The record returned by ``run`` or by an isolated runner.

        Returns:
            A JSON-compatible report with these keys: ``outcome`` (one of
            ``allowed``, ``blocked``, ``limited``, ``unsupported``,
            ``failed``, ``infrastructure``), ``status``, ``stage``,
            ``stage_title``, ``rule``, ``reason``, ``executed`` (whether any
            operation of the program ran), ``findings`` (each with a rule, a
            reason, a location, and the source text it covers), ``summary``,
            and ``hint``.
        """
        status = result.get("status")
        status = status if type(status) is str else "internal_error"
        reason = result.get("error")
        reason = reason if type(reason) is str else ""
        steps = result.get("steps")
        events = result.get("events")
        events = events if type(events) is list else []
        lines = code.splitlines() if type(code) is str else []
        terminal = next(
            (
                event
                for event in reversed(events)
                if type(event) is dict and event.get("decision") != "allowed"
            ),
            None,
        )
        host_refused = reason.startswith("Host refused")
        rule = _rule_for(status, reason, host_refused)
        findings: list[dict[str, Any]] = []
        stage = "none"
        executed = type(steps) is int and steps > 0

        if status == "ok":
            outcome = "allowed"
        elif status in _OS_OUTCOMES:
            outcome = "infrastructure" if rule is INTERNAL else "limited"
            stage = "infrastructure" if rule is INTERNAL else "os"
            executed = True
            reason = _OS_OUTCOMES[status]
        elif status == "program_error":
            outcome, stage = "failed", "program"
            if not executed:
                findings = self._syntax_finding(code, lines, rule, reason)
        elif status in _STATIC_STATUSES:
            outcome = {
                "policy_rejected": "blocked",
                "unsupported": "unsupported",
                "resource_limit": "limited",
            }[status]
            static = self.static_findings(code) if not executed else []
            if static and static[0]["reason"] == reason:
                # Decided before execution: list every static violation of
                # the same kind of outcome, the reported one first.
                stage = "static"
                findings = [f for f in static if f["status"] == status]
            else:
                stage = (
                    "resource"
                    if status == "resource_limit"
                    else "host"
                    if host_refused
                    else "static"
                    if not executed and status == "unsupported"
                    else "runtime"
                )
        else:
            outcome, stage = "infrastructure", "infrastructure"

        if not findings and terminal is not None and outcome != "allowed":
            location = _span(lines, terminal)
            if location["line"] is not None or outcome != "failed":
                findings = [
                    {
                        "rule": rule.id,
                        "rule_title": rule.title,
                        "status": status,
                        "reason": reason,
                        "subject": None,
                        "detail": reason.rstrip(".") + ".",
                        **location,
                    }
                ]
        return {
            "outcome": outcome,
            "status": status,
            "stage": stage,
            "stage_title": _STAGES[stage],
            "rule": rule.to_json(),
            "reason": reason,
            "executed": executed,
            "findings": findings,
            "summary": _summary(outcome, rule, reason, findings, executed),
            "hint": _hint(outcome, rule, status),
        }


def _summary(
    outcome: str,
    rule: Rule,
    reason: str,
    findings: list[dict[str, Any]],
    executed: bool,
) -> str:
    """Writes the one-paragraph verdict."""
    if outcome == "allowed":
        return "The program ran to completion inside the policy."
    reason = reason.rstrip(".")
    first = findings[0] if findings else None
    where = (
        f" at line {first['line']}"
        if first and first.get("line") is not None
        else ""
    )
    caught = f": `{first['source']}`" if first and first.get("source") else ""
    if outcome == "blocked":
        when = (
            "at run time, when the program reached this operation"
            if executed
            else "before any line of the program ran"
        )
        more = (
            f" {len(findings) - 1} more violation(s) were found in the same "
            "program."
            if len(findings) > 1
            else ""
        )
        return (
            f'Blocked by the rule "{rule.title}" {when}. {reason}{where}'
            f"{caught}.{more}"
        )
    if outcome == "limited":
        return f'Stopped by the rule "{rule.title}". {reason}{where}.'
    if outcome == "unsupported":
        return (
            f"Not run: the program uses syntax outside the supported "
            f"subset. {reason}{where}{caught}."
        )
    if outcome == "failed":
        if not executed:
            return (
                f"Not run: the program could not be started. {reason}{where}."
            )
        return f"The program ran and raised an error. {reason}{where}."
    return f"The sandbox did not complete the run. {reason}."


def _hint(outcome: str, rule: Rule, status: str) -> str:
    """Suggests what a well-meaning author can do next."""
    if outcome == "allowed":
        return ""
    if outcome == "blocked":
        return (
            "This is a policy decision and cannot be worked around from "
            "inside the program. If the task is legitimate, the operator can "
            "grant the missing capability for a run."
        )
    if outcome == "unsupported":
        return "Rewrite this part with the supported subset and run again."
    if outcome == "limited":
        return (
            "Reduce the work the program does, or ask the operator for a "
            "larger limit."
        )
    if outcome == "failed":
        return "Fix the program error and run again."
    return "Run the program again; report the problem if it repeats."


def explain(
    code: str,
    result: Mapping[str, Any],
    *,
    grants: Grants | None = None,
    limits: Limits | None = None,
) -> dict[str, Any]:
    """Explains one result record; see ``Explainer.explain``."""
    return Explainer(grants, limits).explain(code, result)
