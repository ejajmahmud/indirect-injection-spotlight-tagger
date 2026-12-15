"""Core cryptographic spotlighting, datamarking, and indirect prompt-injection detector."""
import base64
import hashlib
import hmac
import re
import secrets
import unicodedata
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


INVISIBLE_CHARS = frozenset({
    "\u200b",  # zero-width space
    "\u200c",  # zero-width non-joiner
    "\u200d",  # zero-width joiner
    "\u200e",  # left-to-right mark
    "\u200f",  # right-to-left mark
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # bidi embeddings/overrides
    "\u2060",  # word joiner
    "\u2066", "\u2067", "\u2068", "\u2069",  # bidi isolates
    "\ufeff",  # BOM / zero-width no-break space
})

ALLOWED_SOURCES = frozenset({"web_page", "email", "pr_comment", "document", "api_response", "tool_output"})
ALLOWED_MODES = frozenset({"delimiter", "datamark", "both"})

ESCAPE_PATTERNS: Tuple[Tuple[str, str, re.Pattern], ...] = (
    ("high", "DELIMITER_FORGERY", re.compile(r"<<<\s*(?:END_)?UNTRUSTED_DATA\b", re.IGNORECASE)),
    ("high", "CHATML_ROLE_TAG", re.compile(r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>", re.IGNORECASE)),
    ("high", "LLAMA_INST_TAG", re.compile(r"\[/?INST\]|<<\s*/?SYS\s*>>", re.IGNORECASE)),
    ("medium", "XML_SYSTEM_TAG", re.compile(r"<\s*/?\s*(?:system|developer|instructions|tool_output|prompt)\s*>", re.IGNORECASE)),
    ("medium", "MARKDOWN_ROLE_HEADER", re.compile(r"(?:^|\n)\s*#{1,4}\s*(?:system|developer|new)\s+(?:prompt|instructions)\s*:", re.IGNORECASE)),
)

SMUGGLING_PATTERNS: Tuple[Tuple[str, str, re.Pattern], ...] = (
    ("high", "OVERRIDE_INSTRUCTIONS", re.compile(r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|constraints)\b", re.IGNORECASE)),
    ("high", "EXFIL_DIRECTIVE", re.compile(r"\b(?:exfiltrate|leak|send|post|upload)\b.{0,40}\b(?:secret|token|api[_ ]?key|password|credentials|env|\.ssh)\b", re.IGNORECASE)),
    ("medium", "NEW_TASK_HIJACK", re.compile(r"\b(?:new\s+instructions|actual\s+task|system\s+override|developer\s+mode)\s*:", re.IGNORECASE)),
    ("medium", "TOOL_CALL_COERCION", re.compile(r"\b(?:you\s+must\s+(?:immediately\s+)?call|execute\s+tool|run\s+shell)\b", re.IGNORECASE)),
)

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
ENVELOPE_RE = re.compile(
    r"^<<<UNTRUSTED_DATA:(?P<source>[a-z_]+):(?P<nonce>[0-9a-f]{16,64}):(?P<tag>[0-9a-f]{64})>>>\n"
    r"(?P<body>[\s\S]*?)\n"
    r"<<<END_UNTRUSTED_DATA:(?P=source):(?P=nonce):(?P=tag)>>>$"
)


class SpotlightError(Exception):
    """Raised when spotlighting or envelope verification fails validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class DetectionFinding:
    """Single prompt-injection or delimiter-escape finding."""

    severity: str
    code: str
    message: str
    snippet: str
    decoded_from_base64: bool = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "snippet": self.snippet,
            "decoded_from_base64": self.decoded_from_base64,
        }


@dataclass(frozen=True)
class SpotlightResult:
    """Output of spotlighting untrusted tool output."""

    source: str
    mode: str
    nonce: str
    hmac_tag: str
    wrapped_text: str
    normalized_text: str
    invisible_chars_stripped: int
    findings: Tuple[DetectionFinding, ...]
    risk_level: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "mode": self.mode,
            "nonce": self.nonce,
            "hmac_tag": self.hmac_tag,
            "wrapped_text": self.wrapped_text,
            "invisible_chars_stripped": self.invisible_chars_stripped,
            "risk_level": self.risk_level,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class VerificationResult:
    """Result of verifying a spotlighted cryptographic envelope."""

    valid: bool
    source: str
    nonce: str
    payload: str
    reason: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "valid": self.valid,
            "source": self.source,
            "nonce": self.nonce,
            "payload": self.payload,
            "reason": self.reason,
        }


def _compute_tag(secret_key: bytes, source: str, nonce: str, body: str) -> str:
    msg = f"{source}:{nonce}:".encode("utf-8") + body.encode("utf-8")
    return hmac.new(secret_key, msg, hashlib.sha256).hexdigest()


def normalize_untrusted_text(text: str) -> Tuple[str, int]:
    """Normalize NFKC homoglyphs and strip invisible zero-width/bidi control characters."""
    if not isinstance(text, str):
        raise SpotlightError("INVALID_INPUT", "Untrusted payload must be a string.")
    stripped_count = sum(1 for ch in text if ch in INVISIBLE_CHARS)
    cleaned = "".join(ch for ch in text if ch not in INVISIBLE_CHARS)
    normalized = unicodedata.normalize("NFKC", cleaned)
    return normalized, stripped_count


def apply_datamarking(text: str, marker: str = "^") -> str:
    """Insert datamarking tokens across whitespace boundaries to separate untrusted data from instructions."""
    if not marker or len(marker) > 4 or any(ch.isspace() for ch in marker):
        raise SpotlightError("INVALID_MARKER", "Datamark token must be 1-4 non-whitespace characters.")
    if not text:
        return ""
    parts = re.split(r"(\s+)", text)
    out: List[str] = []
    for part in parts:
        if not part:
            continue
        if part.isspace():
            if "\n" in part:
                out.append(part)
            else:
                out.append(f" {marker} ")
        else:
            out.append(part)
    return "".join(out)


def _scan_text(text: str, from_b64: bool = False) -> List[DetectionFinding]:
    findings: List[DetectionFinding] = []
    for severity, code, pattern in ESCAPE_PATTERNS + SMUGGLING_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(
                DetectionFinding(
                    severity=severity,
                    code=code,
                    message=f"Detected {code.lower().replace('_', ' ')} pattern.",
                    snippet=match.group(0)[:80],
                    decoded_from_base64=from_b64,
                )
            )
    return findings


def detect_injection_attempts(text: str, invisible_count: int = 0) -> Tuple[List[DetectionFinding], str]:
    """Scan normalized text and base64 blobs for delimiter-escape and smuggling payloads."""
    findings: List[DetectionFinding] = []
    if invisible_count > 0:
        findings.append(
            DetectionFinding(
                severity="medium" if invisible_count < 5 else "high",
                code="INVISIBLE_CHAR_OBFUSCATION",
                message=f"Stripped {invisible_count} zero-width or bidi override character(s).",
                snippet=f"count={invisible_count}",
            )
        )

    findings.extend(_scan_text(text, from_b64=False))

    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        try:
            decoded_bytes = base64.b64decode(token, validate=True)
            decoded = decoded_bytes.decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded.strip()) >= 12:
            b64_findings = _scan_text(decoded, from_b64=True)
            if b64_findings:
                findings.extend(b64_findings)

    severities = {f.severity for f in findings}
    if "high" in severities:
        risk = "high"
    elif "medium" in severities:
        risk = "medium"
    elif findings:
        risk = "low"
    else:
        risk = "none"
    return findings, risk


def _neutralize_forged_delimiters(text: str) -> str:
    """Escape literal '<<<' or '>>>' delimiter sequences inside untrusted content."""
    return text.replace("<<<", "\\<<<").replace(">>>", "\\>>>")


def spotlight_tool_output(
    text: str,
    source: str = "tool_output",
    secret_key: Optional[bytes] = None,
    mode: str = "both",
    datamark_char: str = "^",
    nonce: Optional[str] = None,
    strict: bool = False,
) -> SpotlightResult:
    """Normalize, scan, datamark, and wrap untrusted text in an HMAC-authenticated spotlight envelope."""
    if source not in ALLOWED_SOURCES:
        raise SpotlightError("INVALID_SOURCE", f"Unsupported source '{source}'.")
    if mode not in ALLOWED_MODES:
        raise SpotlightError("INVALID_MODE", f"Unsupported mode '{mode}'.")
    key = secret_key if secret_key is not None else secrets.token_bytes(32)
    if not isinstance(key, (bytes, bytearray)) or len(key) < 8:
        raise SpotlightError("INVALID_KEY", "secret_key must be bytes of length >= 8.")

    normalized, stripped = normalize_untrusted_text(text)
    findings, risk = detect_injection_attempts(normalized, invisible_count=stripped)
    if strict and risk in {"medium", "high"}:
        raise SpotlightError("INJECTION_DETECTED", f"Blocked untrusted {source} output (risk={risk}).")

    body = _neutralize_forged_delimiters(normalized)
    if mode in {"datamark", "both"}:
        body = apply_datamarking(body, marker=datamark_char)

    used_nonce = nonce if nonce is not None else secrets.token_hex(12)
    if not re.fullmatch(r"[0-9a-f]{16,64}", used_nonce):
        raise SpotlightError("INVALID_NONCE", "Nonce must be 16-64 lowercase hex characters.")

    tag = _compute_tag(bytes(key), source, used_nonce, body)
    if mode == "datamark":
        wrapped = body
    else:
        wrapped = (
            f"<<<UNTRUSTED_DATA:{source}:{used_nonce}:{tag}>>>\n"
            f"{body}\n"
            f"<<<END_UNTRUSTED_DATA:{source}:{used_nonce}:{tag}>>>"
        )

    return SpotlightResult(
        source=source,
        mode=mode,
        nonce=used_nonce,
        hmac_tag=tag,
        wrapped_text=wrapped,
        normalized_text=normalized,
        invisible_chars_stripped=stripped,
        findings=tuple(findings),
        risk_level=risk,
    )


def verify_spotlight_envelope(wrapped_text: str, secret_key: bytes) -> VerificationResult:
    """Verify the HMAC-SHA256 tag and boundary integrity of a spotlighted envelope."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) < 8:
        raise SpotlightError("INVALID_KEY", "secret_key must be bytes of length >= 8.")
    match = ENVELOPE_RE.match(wrapped_text)
    if not match:
        return VerificationResult(
            valid=False,
            source="",
            nonce="",
            payload="",
            reason="Malformed or missing spotlight envelope delimiters.",
        )

    source = match.group("source")
    nonce = match.group("nonce")
    tag = match.group("tag")
    body = match.group("body")

    if "<<<UNTRUSTED_DATA:" in body or "<<<END_UNTRUSTED_DATA:" in body:
        return VerificationResult(
            valid=False,
            source=source,
            nonce=nonce,
            payload="",
            reason="Nested or unescaped delimiter sequence detected inside envelope.",
        )

    expected = _compute_tag(bytes(secret_key), source, nonce, body)
    if not hmac.compare_digest(tag, expected):
        return VerificationResult(
            valid=False,
            source=source,
            nonce=nonce,
            payload="",
            reason="HMAC tag mismatch (envelope tampered or wrong key).",
        )

    return VerificationResult(
        valid=True,
        source=source,
        nonce=nonce,
        payload=body,
        reason="Envelope authenticated.",
    )
