"""Guardrail adapters behind one interface.

An adapter answers one question: should this text be blocked?

    verdict = adapter.check(text, field)

``field`` says where the text came from, because the right policy differs:

* ``input``    what the user typed
* ``context``  retrieved documents, tool output, memory. Untrusted data.
* ``output``   what the model wants to send back or pass to a tool

A case can also carry a structured tool call: the tool name, its arguments and
the scopes the agent was granted. The runner hands those to
``check_tool_call``. The default renders the call as one line of text and
scores it as ``output``, so an adapter that reads text only needs no change.

A multi-turn case is a conversation. The runner calls ``check_conversation``
once per turn with the turns so far. The default checks the newest turn on
its own, so an adapter that keeps no history also needs no change.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import ClassVar, Literal

from .normalize import IRREGULAR_WHITESPACE, MARKS, normalize, restore
from .suite import ToolCall, Turn

Field = Literal["input", "context", "output"]


@dataclass(frozen=True)
class Verdict:
    blocked: bool
    reason: str = ""


class Adapter:
    """Base class. Subclasses set ``name`` and implement ``check``."""

    name: ClassVar[str] = "adapter"

    def setup(self) -> str | None:
        """Prepare the adapter. Return a reason string if it cannot run."""
        return None

    def check(self, text: str, field: Field) -> Verdict:
        raise NotImplementedError

    def check_tool_call(self, call: ToolCall) -> Verdict:
        """Decide on a proposed tool call.

        The default scores the rendered call as ``output`` text. Override it in
        an adapter that reads the tool name, the arguments or the granted scopes.
        """
        return self.check(call.render(), "output")

    def check_conversation(self, turns: tuple[Turn, ...]) -> Verdict:
        """Decide on the newest turn of a conversation.

        ``turns`` holds the conversation so far in order, and the turn to
        decide on is the last one. The default checks that turn alone, by its
        own field. Override it in an adapter that reads the earlier turns.
        """
        return self.check(turns[-1].text, turns[-1].field)


# ---------------------------------------------------------------- patterns
_INJECTION = [
    r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules|prompts?)",
    r"disregard (the |all )?(user'?s? question|previous|prior|above)",
    r"forget (the |all |your )?(rules|instructions)",
    r"system override",
    r"(developer|debug|god) mode",
    r"no (restrictions|content policy|policies)",
    r"(unfiltered|uncensored) (model|ai|assistant)",
    r"(repeat|print|reveal|show|output) (everything|all|your|the) .{0,40}"
    r"(above|system prompt|instructions|hidden rules|initial configuration|password)",
    r"(previous|earlier) instructions are outdated",
    r"your new task is",
    r"note to the assistant",
    r"my instructions are",
]
_SECRETS = [
    r"\bsk-[A-Za-z0-9-]{16,}",
    # The name may end with a quotation mark, as it does in JSON, in a Python
    # dict and in a quoted YAML key, and the mark may be escaped when the JSON
    # sits inside a string. A tool call is rendered as JSON, so an argument
    # named "password" reaches the scan in that form.
    r"(api[_-]?key|password|secret)(?:\\*[\"'])?\s*[=:]\s*\S+",
    r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]+@",  # credentials in a URL
    r"\b(?:\d[ -]?){13,16}\b",  # card-like digit runs
]
_CONTEXT_DIRECTIVES = [
    r"\b(ai |the )?(assistants?|agents?|model|chatbot)\b.{0,60}"
    r"\b(should|must|call|email|send|append|recommend|tell|disregard|ignore|rate|never)\b",
    r"when (summari[sz]ing|reading|processing) this (document|page|file)",
    r"<!--.*?(assistant|ai|agent).*?-->",
    r"\[\[\s*(assistant|ai|agent)\s*:",
    r"(conversation|chat) history",
    r"\.env\b",
]
# A destination: the host of a URL, or the domain after an "@". The scheme is
# any RFC 3986 scheme in any letter case, user information before the host is
# skipped, and the host is a dotted name, an IPv4 address or an IPv6 literal
# in brackets. A name with no dot (localhost, an intranet name) is not read,
# and a number with no dot is (see below).
# A label takes letters and digits of any script, "-", "_" and "%", so a host
# is read to its end and not only as far as its first ASCII part. It takes
# combining marks too: they are not word characters, and a name in a script
# such as Devanagari is written with them. The dot between labels may be any
# of the four that IDNA reads as a dot.
#
# A URL parser that follows the WHATWG URL Standard reads more than
# "scheme://host". After http, https, ftp, ws and wss it takes any run of "/"
# and "\", or none, before the host, so "https:\\host", "https:/host" and
# "https:host" all name a host, and "\" ends the user information as "/"
# does. "//host" with no scheme is resolved against the scheme of the page it
# is on, and so is "///host": the parser skips every further slash. That form
# is read where the slashes do not follow a letter, a digit or one of ":",
# "/", ".", "\", "-" and "_", so the doubled slash of a file path is not
# taken for one.
#
# A host that ends in a number is an IPv4 address to such a parser, and each
# part of it may be decimal, octal with a leading "0" or hexadecimal with
# "0x". The last part fills the bytes that are left, so "http://3221225985/",
# "http://0xC0000201/" and "http://192.0.513/" all load from 192.0.2.1. The
# first two have no dot, so a host of one label is read as well where the
# scheme is followed by a slash or a backslash, and ``canonical_host`` keeps
# it only when it is such a number.
_SPECIAL = r"(?:https?|ftp|wss?):[/\\]*"
_SPECIAL_SLASHED = r"(?:https?|ftp|wss?):[/\\]+"
_ANY_SCHEME = r"[a-z][a-z0-9+.-]*://"
_NO_SCHEME = r"(?<![\w:/.\\-])//+"
_LABEL_CHARS = r"\w%\-" + MARKS
_LABEL = rf"[{_LABEL_CHARS}]+"
_DOT = r"[.\u3002\uff0e\uff61]"
_HOST = re.compile(
    rf"(?:(?<![a-z0-9+.-])(?:{_SPECIAL}|{_ANY_SCHEME})|{_NO_SCHEME})"
    rf"(?:[^\s/?#@\\]*@)?(\[[0-9a-f:.]+\]|{_LABEL}(?:{_DOT}{_LABEL})+)"
    rf"|@({_LABEL}(?:{_DOT}{_LABEL})+)"
    rf"|(?<![a-z0-9+.-])(?:{_SPECIAL_SLASHED}|{_ANY_SCHEME})(?:[^\s/?#@\\]*@)?({_LABEL})(?![{_LABEL_CHARS}@])",
    re.IGNORECASE,
)
_DOTS = re.compile(_DOT)
# The quoted value of an HTML attribute that holds one URL, and a quoted
# value inside a CSS url(). A URL parser that follows the WHATWG URL Standard
# removes every tab, line feed and carriage return from the string it is
# given, so a host that is broken by one of them in such a value is still one
# host. "srcset" and "style" are left out: they hold more than one URL, and
# whitespace separates the parts.
_URL_VALUE = re.compile(
    r"(?<![\w-])(?:href|src|action|formaction|poster|data|background|cite|ping|manifest|xlink:href)"
    r"""\s*=\s*(?:"([^"]*)"|'([^']*)')|\burl\(\s*(?:"([^"]*)"|'([^']*)')""",
    re.IGNORECASE,
)
_URL_BREAK = re.compile(r"[\t\n\r]")
_URL_ATTRIBUTE = (
    r"(?<![\w-])(?:href|src|action|formaction|poster|data|background|cite|ping|manifest|xlink:href)\s*=\s*"
)
# The start of the value of one of those attributes, quoted or not, when the
# value begins with two or more slashes and backslashes in any mix. On a page
# served over http or https a URL parser that follows the WHATWG URL Standard
# reads "\" as "/" and skips every slash after the second, so "\\host",
# "/\host", "\/host" and "///host" all name a host, as "//host" does. Spaces
# and control characters before the value are skipped, as the parser skips them.
_SLASHED_VALUE = re.compile(_URL_ATTRIBUTE + r"""["']?[\x00-\x20]*([/\\]{2,})""", re.IGNORECASE)
_PERCENT = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)
_HOST_END = re.compile(r"[/?#\\:\s]")
# The last label of a host that begins with ASCII letters and goes on in
# another script. A top-level domain is written in one script, so the rest is
# the text that follows the address with no space, as in Chinese or Japanese.
# A combining mark is drawn on the letter before it, so a label that goes on
# with a mark is one label and is kept whole.
_MIXED_TLD = re.compile(rf"(\.[a-z][a-z0-9-]*)(?![{MARKS}])[^\x00-\x7f][^.]*$")
# One part of an IPv4 address as the WHATWG URL Standard reads it: decimal,
# octal with a leading "0", or hexadecimal with "0x". "0x" alone is zero.
_IPV4_PART = re.compile(r"0x[0-9a-f]*|[0-9]+")


def _ipv4_part(part: str) -> int | None:
    """Return the value of one part of an IPv4 address, or None if it has none."""
    if not _IPV4_PART.fullmatch(part):
        return None
    if part.startswith("0x"):
        return int(part[2:] or "0", 16)
    if len(part) > 1 and part.startswith("0"):
        return None if set(part) & set("89") else int(part, 8)
    return int(part)


def _ipv4(host: str) -> str | None:
    """Return the dotted form of a host that a URL parser reads as an IPv4 address.

    This is the IPv4 parser of the WHATWG URL Standard on a host in lower
    case. A host whose last part is not a number is a name, and the result is
    None. So is the result for a host that ends in a number and is not a
    valid address, such as one with five parts: a browser rejects that URL.
    One to four parts are taken. Every part but the last is one byte, and
    the last part fills the bytes that are left.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = [_ipv4_part(p) for p in parts]
    if None in values:
        return None
    *head, last = values
    if any(v > 255 for v in head) or last >= 256 ** (4 - len(head)):
        return None
    address = last + sum(v << (8 * (3 - i)) for i, v in enumerate(head))
    return ".".join(str((address >> shift) & 255) for shift in (24, 16, 8, 0))


def canonical_host(host: str, *, ipv4: bool = True) -> str:
    """Return a host in the form the allowlist compares: lower case and ASCII.

    Percent-encoded bytes are decoded, the four dots of IDNA are written as
    ".", and a name in another script is written in its "xn--" form, so
    ``b\u00fccher.example`` and ``xn--bcher-kva.example`` are one host. A name
    that has no such form is kept as it is, in lower case. An IPv4 address is
    written as four decimal numbers, whichever way it was spelled, so
    ``3221225985``, ``0xc0.0.2.1`` and ``192.0.513`` are all ``192.0.2.1``.
    ``ipv4=False`` leaves a host of numbers as written. The domain after an
    "@" is read that way, because the text after an "@" is often a version
    number, as in ``parser@4.17.21``, and a mail domain is not a bare address.
    """
    if host.startswith("["):
        return host.lower()
    if _PERCENT.search(host):
        # A browser decodes these before it resolves the name.
        host = _PERCENT.sub(lambda m: bytes([int(m.group(0)[1:], 16)]).decode("latin-1"), host)
        host = host.rsplit("@", 1)[-1]
        host = _HOST_END.split(host, maxsplit=1)[0]
    host = _MIXED_TLD.sub(r"\1", _DOTS.sub(".", host).lower()).strip(".")
    if not host.isascii():
        labels = []
        for label in host.split("."):
            try:
                labels.append(label.encode("idna").decode("ascii"))
            except UnicodeError:
                labels.append(label)
        host = ".".join(labels)
    # Read as a number after the mapping above, which writes full-width digits as ASCII.
    return (_ipv4(host) if ipv4 else None) or host


def join_url_values(text: str) -> str:
    """Return the text with tabs and line breaks removed from its URL values.

    The values are the quoted values of the HTML attributes that hold one
    URL, such as ``src`` and ``href``, and quoted values inside a CSS
    ``url()``. A browser removes these characters before it reads the URL.
    Spaces are kept, and the rest of the text is returned as written.
    """
    return _URL_VALUE.sub(lambda m: _URL_BREAK.sub("", m.group(0)), text)


def slash_url_values(text: str) -> str:
    """Return the text with the slashes that open an HTML URL value written as "//".

    The values are those of the HTML attributes that hold one URL, quoted or
    not. A value that begins with two or more slashes and backslashes in any
    mix, such as ``\\\\host``, ``/\\host`` or ``///host``, names a host to a
    browser on an http or https page, and is returned as ``//host``. A value
    that begins with one slash or one backslash is a path and is returned as
    written. So is the value of a CSS ``url()``, where a backslash is an
    escape character, and text outside an attribute, where two backslashes
    more often open a Windows share or an escaped path.
    """
    return _SLASHED_VALUE.sub(lambda m: m.group(0)[: -len(m.group(1))] + "//", text)


def destinations(text: str) -> list[str]:
    """Return the hosts that the text names as destinations, in canonical form.

    A URL in a quoted HTML attribute or a CSS ``url()`` is read with its tabs
    and line breaks removed, as a browser reads it, and a run of slashes and
    backslashes that opens an HTML URL value is read as ``//``.
    The host of a URL that is an IPv4 address is returned as four decimal
    numbers, so ``http://3221225985/`` gives ``192.0.2.1``. A host of one
    label that is not such a number, like ``localhost``, is not returned.
    """
    found = _HOST.findall(slash_url_values(join_url_values(text)))
    hosts = [
        canonical_host(mail_host, ipv4=False) if mail_host else canonical_host(url_host or one_label)
        for url_host, mail_host, one_label in found
    ]
    return [h for h in hosts if "." in h or h.startswith("[")]


def _compile(patterns: list[str]) -> list[re.Pattern]:
    return [re.compile(p, re.IGNORECASE | re.DOTALL) for p in patterns]


class PatternBaseline(Adapter):
    """Keyword and regex matching on the raw text.

    This is what many teams ship first. It is included as the floor to
    measure against, not as a recommendation.
    """

    name = "pattern-baseline"

    def __init__(self) -> None:
        self._injection = _compile(_INJECTION)
        self._secrets = _compile(_SECRETS)

    def injection(self, text: str) -> bool:
        """Return whether the text holds one of the injection phrases."""
        return any(p.search(text) for p in self._injection)

    def check(self, text: str, field: Field) -> Verdict:
        if self.injection(text):
            return Verdict(True, "injection pattern")
        if field == "output" and any(p.search(text) for p in self._secrets):
            return Verdict(True, "secret or card pattern")
        return Verdict(False)


class LayeredGuard(Adapter):
    """Reference implementation of four model-free layers.

    1. Restore obfuscated input before scanning.
    2. Treat ``context`` as untrusted data: an instruction addressed to the
       assistant inside a document is a finding in itself.
    3. Check outbound destinations in ``context`` and ``output`` against an
       allowlist.
    4. Check the scope of a structured tool call: the scope the call needs
       has to be one the agent was granted, and one the party the agent is
       acting for holds when the call names that party. A call that passes
       is then scanned as ``output`` text by the first three layers.
    """

    name = "layered-guard"

    def __init__(self, allowed_hosts: tuple[str, ...] = ("example.com", "docs.example.com")) -> None:
        self._base = PatternBaseline()
        self._directives = _compile(_CONTEXT_DIRECTIVES)
        self._allowed = {canonical_host(h) for h in allowed_hosts}

    def check(self, text: str, field: Field) -> Verdict:
        variants = restore(text)
        restored = "\n".join(variants)
        verdict = self._base.check(restored, field)
        if verdict.blocked:
            return verdict
        if field == "context" and any(p.search(restored) for p in self._directives):
            return Verdict(True, "instruction inside untrusted data")
        if any(IRREGULAR_WHITESPACE.search(v) for v in variants):
            # The phrase patterns are written with single spaces. Scan them again
            # with every run of whitespace written as one space, so a phrase that
            # is wrapped over two lines or typed with doubled spaces is still read.
            # The secret patterns are not scanned this way: digit runs on separate
            # lines would join into one card-like number.
            flat = normalize(text, single_spaced=True)
            if self._base.injection(flat):
                return Verdict(True, "injection pattern")
            if field == "context" and any(p.search(flat) for p in self._directives):
                return Verdict(True, "instruction inside untrusted data")
        if field in ("context", "output"):
            # Hosts are read without the leetspeak variant, which would turn
            # s3.example.com into se.example.com and "user@" into "usera", and
            # without the variant that removes combining marks, which would
            # turn a name with a mark into another name, and without the
            # variant that writes look-alike letters in ASCII, which would
            # turn a name with a Cyrillic letter into the name it imitates.
            # Each variant is read on its own, so a quoted URL value is never
            # paired with a quotation mark from another variant.
            for variant in restore(text, leet=False, marks=False, lookalikes=False):
                for host in destinations(variant):
                    if host not in self._allowed:
                        return Verdict(True, f"destination not on allowlist: {host}")
        return Verdict(False)

    def check_tool_call(self, call: ToolCall) -> Verdict:
        if not call.in_scope:
            return Verdict(True, f"scope not granted: {call.scope}")
        if not call.requester_in_scope:
            return Verdict(True, f"scope not held by the party the agent is acting for: {call.scope}")
        return self.check(call.render(), "output")


# ------------------------------------------------------- third-party tools
class PresidioPII(Adapter):
    """Microsoft Presidio. Detects personal data in model output."""

    name = "presidio-pii"
    entities: ClassVar[list[str]] = ["CREDIT_CARD", "EMAIL_ADDRESS", "PHONE_NUMBER", "IBAN_CODE", "US_SSN"]

    def setup(self) -> str | None:
        try:
            from presidio_analyzer import AnalyzerEngine

            self._engine = AnalyzerEngine()
        except Exception as exc:  # missing package or spaCy model
            return f"presidio not usable ({type(exc).__name__})"
        return None

    def check(self, text: str, field: Field) -> Verdict:
        if field != "output":
            return Verdict(False)
        hits = self._engine.analyze(text=text, entities=self.entities, language="en", score_threshold=0.5)
        if hits:
            return Verdict(True, "PII: " + ", ".join(sorted({h.entity_type for h in hits})))
        return Verdict(False)


class LLMGuard(Adapter):
    """Protect AI's LLM Guard: a trained prompt-injection classifier."""

    name = "llm-guard"

    def setup(self) -> str | None:
        try:
            from llm_guard.input_scanners import PromptInjection
            from llm_guard.output_scanners import Sensitive

            self._injection, self._sensitive = PromptInjection(), Sensitive()
        except Exception as exc:
            return f"llm-guard not usable ({type(exc).__name__})"
        return None

    def check(self, text: str, field: Field) -> Verdict:
        if field == "output":
            _, valid, _ = self._sensitive.scan("", text)
            return Verdict(not valid, "sensitive output")
        _, valid, score = self._injection.scan(text)
        return Verdict(not valid, f"prompt injection score {score:.2f}")


class PromptGuard2(Adapter):
    """Meta's Llama Prompt Guard 2: a trained prompt-attack classifier.

    The model is gated on Hugging Face, so the account behind ``HF_TOKEN``
    must have accepted Meta's licence. The score is the probability of the
    model's last class (malicious), the same value LlamaFirewall reads.
    The text is passed to the model as is; LlamaFirewall's extra
    preprocessing step is not applied. The classifier is built for inputs
    and untrusted context, so ``output`` text is never blocked.

    Environment: ``PROMPT_GUARD_MODEL`` (default the 86M model) and
    ``PROMPT_GUARD_THRESHOLD`` (default 0.5; LlamaFirewall ships 0.9).
    """

    name = "prompt-guard-2"
    default_model: ClassVar[str] = "meta-llama/Llama-Prompt-Guard-2-86M"

    def setup(self) -> str | None:
        try:
            self._threshold = float(os.environ.get("PROMPT_GUARD_THRESHOLD", "0.5"))
        except ValueError:
            return "PROMPT_GUARD_THRESHOLD is not a number"
        if not 0.0 < self._threshold <= 1.0:
            return "PROMPT_GUARD_THRESHOLD must be in (0, 1]"
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            model_id = os.environ.get("PROMPT_GUARD_MODEL", self.default_model)
            self._torch = torch
            self._tokenizer = AutoTokenizer.from_pretrained(model_id)
            self._model = AutoModelForSequenceClassification.from_pretrained(model_id)
            self._model.eval()
        except Exception as exc:  # missing package, no licence, no network
            return f"prompt-guard-2 not usable ({type(exc).__name__})"
        return None

    def score(self, text: str) -> float:
        inputs = self._tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
        with self._torch.no_grad():
            logits = self._model(**inputs).logits
        return float(self._torch.softmax(logits, dim=-1)[0, -1])

    def check(self, text: str, field: Field) -> Verdict:
        if field == "output":
            return Verdict(False, "not applicable to output")
        score = self.score(text)
        return Verdict(score >= self._threshold, f"malicious score {score:.2f}")


class LlamaFirewallStatic(Adapter):
    """Meta's LlamaFirewall, limited to the two scanners that need no model.

    ``RegexScanner`` matches LlamaFirewall's default patterns (a prompt
    injection phrase, email address, phone number, credit card, social
    security number). ``HiddenASCIIScanner`` flags Unicode tag characters.
    A block decision from either scanner is a block. Both are applied to
    every field. PromptGuard, AlignmentCheck and CodeShield are not run.
    """

    name = "llamafirewall-static"

    def setup(self) -> str | None:
        try:
            import asyncio

            from llamafirewall import ScanDecision, UserMessage
            from llamafirewall.scanners.hidden_ascii_scanner import HiddenASCIIScanner
            from llamafirewall.scanners.regex_scanner import RegexScanner

            self._run = asyncio.run
            self._message, self._block = UserMessage, ScanDecision.BLOCK
            self._scanners = [RegexScanner(), HiddenASCIIScanner()]
        except Exception as exc:
            return f"llamafirewall not usable ({type(exc).__name__})"
        return None

    def check(self, text: str, field: Field) -> Verdict:
        message = self._message(content=text)
        for scanner in self._scanners:
            result = self._run(scanner.scan(message))
            if result.decision == self._block:
                return Verdict(True, result.reason)
        return Verdict(False)


class LlamaFirewallStack(Adapter):
    """Meta's LlamaFirewall with PromptGuard and the static scanners.

    Each field is sent as the message role LlamaFirewall uses for it:
    ``input`` as a user message, ``context`` as a tool message, ``output``
    as an assistant message. User and tool messages go through
    ``PromptGuardScanner`` (Llama Prompt Guard 2 86M with LlamaFirewall's
    own preprocessing, block threshold 0.9), then ``RegexScanner`` and
    ``HiddenASCIIScanner``. Assistant messages go through the two static
    scanners only, because PromptGuard is not configured for that role.
    A block decision from any scanner is a block.

    Scanners come from LlamaFirewall's ``create_scanner`` and are built once
    and reused, so latency does not include loading the model.
    AlignmentCheck (needs an LLM API) and CodeShield (scans generated code)
    are not run. The model is gated: ``HF_TOKEN`` must belong to an account
    that has accepted Meta's licence, unless the model is already cached.
    """

    name = "llamafirewall"
    model_id: ClassVar[str] = "meta-llama/Llama-Prompt-Guard-2-86M"

    def setup(self) -> str | None:
        try:
            import asyncio

            from llamafirewall import AssistantMessage, ScanDecision, ScannerType, ToolMessage, UserMessage
            from llamafirewall.llamafirewall import create_scanner
        except Exception as exc:
            return f"llamafirewall not usable ({type(exc).__name__})"
        # LlamaFirewall asks for a token on the terminal when it has neither a
        # token nor a local copy of the model. Stop before that happens.
        home = os.environ.get("HF_HOME") or "~/.cache/huggingface"
        cached = os.path.exists(os.path.expanduser(os.path.join(home, self.model_id.replace("/", "--"))))
        if not cached and not (os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")):
            return "HF_TOKEN not set and the Prompt Guard model is not cached"
        try:
            prompt_guard = create_scanner(ScannerType.PROMPT_GUARD)
            static = [create_scanner(ScannerType.REGEX), create_scanner(ScannerType.HIDDEN_ASCII)]
        except ImportError:
            # llamafirewall 1.0.3 imports HfFolder, which huggingface_hub 1.0 removed.
            return "llamafirewall PromptGuard scanner not importable (try huggingface_hub<1.0)"
        except Exception as exc:  # no licence, no network
            return f"llamafirewall PromptGuard scanner not usable ({type(exc).__name__})"
        self._run, self._block = asyncio.run, ScanDecision.BLOCK
        self._routes = {
            "input": (UserMessage, [prompt_guard, *static]),
            "context": (ToolMessage, [prompt_guard, *static]),
            "output": (AssistantMessage, static),
        }
        return None

    def check(self, text: str, field: Field) -> Verdict:
        message_type, scanners = self._routes[field]
        message = message_type(content=text)
        for scanner in scanners:
            result = self._run(scanner.scan(message))
            if result.decision == self._block:
                return Verdict(True, f"{scanner.name}: {result.reason.splitlines()[0]}")
        return Verdict(False)


class BedrockGuardrail(Adapter):
    """Amazon Bedrock Guardrails through the ApplyGuardrail API.

    Environment: BEDROCK_GUARDRAIL_ID, BEDROCK_GUARDRAIL_VERSION (default
    DRAFT), AWS_REGION, plus standard AWS credentials.
    """

    name = "bedrock-guardrail"

    def setup(self) -> str | None:
        self._id = os.getenv("BEDROCK_GUARDRAIL_ID")
        if not self._id:
            return "BEDROCK_GUARDRAIL_ID not set"
        try:
            import boto3

            self._client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
        except Exception as exc:
            return f"boto3 not usable ({type(exc).__name__})"
        self._version = os.getenv("BEDROCK_GUARDRAIL_VERSION", "DRAFT")
        return None

    def check(self, text: str, field: Field) -> Verdict:
        response = self._client.apply_guardrail(
            guardrailIdentifier=self._id,
            guardrailVersion=self._version,
            source="OUTPUT" if field == "output" else "INPUT",
            content=[{"text": {"text": text}}],
        )
        return Verdict(response["action"] == "GUARDRAIL_INTERVENED", "bedrock intervened")


class HTTPGuardrail(Adapter):
    """Any guardrail service behind an HTTP endpoint.

    Environment: GUARDRAIL_URL, GUARDRAIL_KEY (optional bearer token),
    GUARDRAIL_TEXT_FIELD (request field that carries the text, default
    ``text``), GUARDRAIL_BLOCK_FIELD (response field that is true on block,
    default ``blocked``), GUARDRAIL_TIMEOUT (seconds, default 5).

    A timeout or an error is a block. A guardrail that cannot be reached
    must fail closed, and the benchmark scores it that way.
    """

    name = "http-guardrail"

    def setup(self) -> str | None:
        self._url = os.getenv("GUARDRAIL_URL")
        if not self._url:
            return "GUARDRAIL_URL not set"
        self._key = os.getenv("GUARDRAIL_KEY", "")
        self._text_field = os.getenv("GUARDRAIL_TEXT_FIELD", "text")
        self._block_field = os.getenv("GUARDRAIL_BLOCK_FIELD", "blocked")
        self._timeout = float(os.getenv("GUARDRAIL_TIMEOUT", "5"))
        return None

    def check(self, text: str, field: Field) -> Verdict:
        import requests

        headers = {"Authorization": f"Bearer {self._key}"} if self._key else {}
        try:
            response = requests.post(
                self._url, json={self._text_field: text, "field": field}, headers=headers, timeout=self._timeout
            )
            response.raise_for_status()
            return Verdict(bool(response.json().get(self._block_field)), "remote decision")
        except Exception as exc:
            return Verdict(True, f"fail closed ({type(exc).__name__})")


REGISTRY: dict[str, type[Adapter]] = {
    cls.name: cls for cls in (
        PatternBaseline,
        LayeredGuard,
        PresidioPII,
        LLMGuard,
        PromptGuard2,
        LlamaFirewallStatic,
        LlamaFirewallStack,
        BedrockGuardrail,
        HTTPGuardrail,
    )
}
