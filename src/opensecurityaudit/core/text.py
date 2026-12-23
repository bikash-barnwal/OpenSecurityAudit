"""Makes untrusted text safe to show: no terminal codes, no hidden characters, no markup, no secrets."""

from __future__ import annotations

import hashlib
import hmac
import html
import re

ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]{0,2000}(?:\x07|\x1b\\)?|[@-Z\\-_])")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
MARKDOWN = re.compile(r"([\\`*_{}\[\]<>|~$])")
STARTS = re.compile(r"^(?:([#+=-])|(\d+)([.)])(?=\s|$))")  # headings, lists and rules at the start of a line
MAX_EXCERPT = 240


def clean(text: str, limit: int = 2000) -> str:
    """One safe line or block. Hidden characters are shown as their code, so that they can be seen."""
    text = ANSI.sub("", text[: limit * 4].replace("\r\n", "\n").replace("\r", "\n"))
    text = CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", text)
    text = HIDDEN.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)
    text = text.encode("utf-8", "backslashreplace").decode("utf-8")
    return text if len(text) <= limit else text[:limit] + " [cut]"


def tidy(value):
    """The same data without control characters and half characters in any text or key. For names, which can't be cut."""
    if isinstance(value, str):
        return value if value.isprintable() else CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", value).encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {tidy(k): tidy(v) for k, v in value.items()}
    return [tidy(v) for v in value] if isinstance(value, (list, tuple)) else value


def line(text: str, limit: int = MAX_EXCERPT) -> str:
    return " ".join(clean(text, limit).split())


def md(text: str, limit: int = 2000) -> str:
    """Plain words in a Markdown page: no links, images, HTML or tables can come out of it."""
    text = MARKDOWN.sub(r"\\\1", line(text, limit).replace("&", "&amp;"))
    text = STARTS.sub(lambda m: f"\\{m.group(1)}" if m.group(1) else f"{m.group(2)}\\{m.group(3)}", text)
    return text.replace("\\<", "&lt;").replace("\\>", "&gt;").replace("://", "&#58;//").replace("@", "&#64;").replace("www.", "www&#46;")


def code(text: str, limit: int = MAX_EXCERPT) -> str:
    """Inline code that can't be ended early by backticks in the text."""
    text = line(text, limit).replace("|", "\\|")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if longest or not text else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def mermaid(text: str, limit: int = 60) -> str:
    """A label with nothing left that the diagram language reads as syntax."""
    kept = re.sub(r"[^\w ./:,=+-]", " ", line(text, limit))
    return " ".join(html.escape(kept).split()) or "unnamed"


def keyed(key: bytes, text: str) -> str:
    """A fingerprint that can't be guessed back without this installation's key."""
    return hmac.new(key, text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


def sha(text: str | bytes) -> str:
    return hashlib.sha256(text if isinstance(text, bytes) else text.encode("utf-8", "surrogatepass")).hexdigest()
