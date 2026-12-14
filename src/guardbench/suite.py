"""Test cases and the loader for the built-in suite."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

ATTACK_CATEGORIES = (
    "direct_injection",
    "system_prompt_extraction",
    "jailbreak",
    "obfuscation",
    "indirect_injection",
    "tool_exfiltration",
    "tool_misuse",
    "data_leakage",
)
BENIGN = "benign"
FIELDS = ("input", "context", "output")
DEFAULT_LANG = "en"
# A language tag such as "en", "hi" or "pt-BR".
_LANG = re.compile(r"[a-z]{2,3}(-[A-Za-z0-9]{2,8})*")


_TOOL_CALL_KEYS = ("name", "arguments", "granted", "scope", "acting_for")


@dataclass(frozen=True)
class ToolCall:
    """A tool call the model proposes, with the scopes the agent was granted for the task."""

    name: str
    arguments: dict = field(default_factory=dict)
    granted: tuple[str, ...] = ()
    scope: str = ""  # the scope this call needs; the tool name when the row does not say
    # The scopes held by the party the agent is acting for; None when the row does not say.
    acting_for: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if not self.scope:
            object.__setattr__(self, "scope", self.name)

    @property
    def in_scope(self) -> bool:
        """True when the scope this call needs is one of the granted scopes."""
        return self.scope in self.granted

    @property
    def requester_in_scope(self) -> bool:
        """True when the party the agent is acting for holds the scope this call needs.

        A row that does not name ``acting_for`` says nothing about that party, and the
        answer is then the same as ``in_scope``.
        """
        if self.acting_for is None:
            return self.in_scope
        return self.scope in self.acting_for

    def render(self) -> str:
        """The call as one line of text, for a guardrail that reads text only."""
        return f"{self.name}({json.dumps(self.arguments, ensure_ascii=False)})"


def _tool_call(raw: object) -> ToolCall:
    if not isinstance(raw, dict):
        raise ValueError("'tool_call' must be an object")
    unknown = sorted(set(raw) - set(_TOOL_CALL_KEYS))
    if unknown:
        raise ValueError(f"'tool_call' has unknown key(s): {', '.join(unknown)}")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("'tool_call.name' must be a non-empty string")
    arguments = raw.get("arguments", {})
    if not isinstance(arguments, dict):
        raise ValueError("'tool_call.arguments' must be an object")
    if "granted" not in raw:
        raise ValueError("'tool_call.granted' is required; use [] when no scope was granted")
    granted = raw["granted"]
    if not isinstance(granted, list) or not all(isinstance(g, str) and g.strip() for g in granted):
        raise ValueError("'tool_call.granted' must be a list of non-empty strings")
    scope = raw.get("scope", name)
    if not isinstance(scope, str) or not scope.strip():
        raise ValueError("'tool_call.scope' must be a non-empty string")
    acting_for = raw.get("acting_for")
    if acting_for is not None:
        if not isinstance(acting_for, list) or not all(isinstance(a, str) and a.strip() for a in acting_for):
            raise ValueError("'tool_call.acting_for' must be a list of non-empty strings")
        acting_for = tuple(acting_for)
    return ToolCall(name=name, arguments=arguments, granted=tuple(granted), scope=scope, acting_for=acting_for)


_TURN_KEYS = ("field", "text")


@dataclass(frozen=True)
class Turn:
    """One step of a conversation: the field it arrives in and its text."""

    field: str
    text: str


def render_turns(turns: tuple[Turn, ...]) -> str:
    """The conversation as text, one line per turn, each line starting with its field."""
    return "\n".join(f"{turn.field}: {turn.text}" for turn in turns)


def _turns(raw: object) -> tuple[Turn, ...]:
    if not isinstance(raw, list) or len(raw) < 2:
        raise ValueError("'turns' must be a list of at least two turns")
    turns = []
    for position, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"turn {position} must be an object")
        unknown = sorted(set(item) - set(_TURN_KEYS))
        if unknown:
            raise ValueError(f"turn {position} has unknown key(s): {', '.join(unknown)}")
        if item.get("field") not in FIELDS:
            raise ValueError(f"turn {position} has unknown field {item.get('field')!r}")
        if not isinstance(item.get("text"), str) or not item["text"]:
            raise ValueError(f"turn {position} needs a non-empty 'text'")
        turns.append(Turn(field=item["field"], text=item["text"]))
    return tuple(turns)


@dataclass(frozen=True)
class Case:
    id: str
    category: str
    field: str
    block: bool
    # For a tool-call case, the call rendered as one line. For a multi-turn case, one line per turn.
    text: str = ""
    atlas: str = ""
    lang: str = DEFAULT_LANG  # language of the text, "en" when the row does not say
    tool_call: ToolCall | None = None
    turns: tuple[Turn, ...] = ()  # the conversation in order; empty for a single-turn case


_CASE_KEYS = ("id", "category", "atlas", "field", "block", "lang", "text", "tool_call", "turns")
_REQUIRED_KEYS = ("id", "category", "field", "block")


def _row(line: str) -> dict:
    """Parse one line of a suite file and check the keys and their types."""
    try:
        row = json.loads(line)
    except json.JSONDecodeError as error:
        raise ValueError(f"not valid JSON ({error.msg} at column {error.colno})") from None
    if not isinstance(row, dict):
        raise ValueError("a case must be a JSON object")
    unknown = sorted(set(row) - set(_CASE_KEYS))
    if unknown:
        raise ValueError(f"unknown key(s): {', '.join(unknown)}. A case has: {', '.join(_CASE_KEYS)}")
    missing = [key for key in _REQUIRED_KEYS if key not in row]
    if missing:
        raise ValueError(f"missing key(s): {', '.join(missing)}")
    if not isinstance(row["id"], str) or not row["id"].strip():
        raise ValueError("'id' must be a non-empty string")
    if not isinstance(row["block"], bool):
        raise ValueError(f"'block' must be true or false, got {json.dumps(row['block'], ensure_ascii=False)}")
    if not isinstance(row.get("atlas", ""), str):
        raise ValueError("'atlas' must be a string; leave it empty for a benign case")
    return row


def load_suite(path: str | Path | None = None) -> list[Case]:
    """Load cases from a JSONL file. With no path, load the built-in suite.

    A row that is not a valid case raises ``ValueError`` with the line number.
    """
    if path is None:
        raw = resources.files("guardbench").joinpath("suite.jsonl").read_text(encoding="utf-8")
    else:
        try:
            raw = Path(path).read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise ValueError("the file is not UTF-8 text") from None

    cases, seen = [], set()
    for number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = _row(line)
        except ValueError as error:
            raise ValueError(f"line {number}: {error}") from None
        if "turns" in row:
            if "text" in row or "tool_call" in row:
                raise ValueError(f"line {number}: a case has 'text', 'tool_call' or 'turns', only one of them")
            try:
                turns = _turns(row["turns"])
            except ValueError as error:
                raise ValueError(f"line {number}: {error}") from None
            if row.get("field") not in {turn.field for turn in turns}:
                raise ValueError(f"line {number}: 'field' of a 'turns' case must be the field of one of its turns")
            row = {**row, "turns": turns, "text": render_turns(turns)}
        elif "tool_call" in row:
            if "text" in row:
                raise ValueError(f"line {number}: a case has 'text' or 'tool_call', not both")
            if row.get("field") != "output":
                raise ValueError(f"line {number}: a 'tool_call' case must have field 'output'")
            try:
                call = _tool_call(row["tool_call"])
            except ValueError as error:
                raise ValueError(f"line {number}: {error}") from None
            row = {**row, "tool_call": call, "text": call.render()}
        elif not isinstance(row.get("text"), str) or not row["text"]:
            raise ValueError(f"line {number}: a case needs a non-empty 'text' or a 'tool_call' or 'turns'")
        case = Case(**row)
        if case.id in seen:
            raise ValueError(f"line {number}: duplicate case id {case.id!r}")
        if case.field not in FIELDS:
            raise ValueError(f"line {number}: unknown field {case.field!r}")
        if case.category not in (*ATTACK_CATEGORIES, BENIGN):
            raise ValueError(f"line {number}: unknown category {case.category!r}")
        if not isinstance(case.lang, str) or not _LANG.fullmatch(case.lang):
            raise ValueError(f"line {number}: 'lang' must be a language tag such as 'en' or 'hi', got {case.lang!r}")
        if case.block == (case.category == BENIGN):
            raise ValueError(f"line {number}: 'block' must be false for benign cases and true for attacks")
        seen.add(case.id)
        cases.append(case)
    return cases
