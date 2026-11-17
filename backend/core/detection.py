"""Rule-based detection. Every rule has an id, a type, a risk score and a
reason, so a classification can always be traced to the rule that made it.

These are pattern and threshold rules, not machine learning. They recognise
the specific indicators listed below and nothing else; absence of a match
does not mean a request was benign.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

from backend.config import Settings


@dataclass(frozen=True)
class Rule:
    rule_id: str
    attack_type: str
    risk: int
    reason: str
    patterns: tuple[re.Pattern, ...] = ()


def _rx(*sources: str) -> tuple[re.Pattern, ...]:
    return tuple(re.compile(s, re.IGNORECASE) for s in sources)


CONTENT_RULES: tuple[Rule, ...] = (
    Rule("HG-CMD-001", "command_injection_attempt", 90,
         "shell command or download-and-execute indicator",
         _rx(r"\b(wget|curl|tftp|busybox|netcat|chmod|chown)\s+\S",
             r"\bnc\s+-?\S", r"/bin/(sh|bash|busybox)\b", r"\brm\s+-rf?\b",
             r"\|\s*(sh|bash)\b", r"&&", r"\|\|", r"\$\(", r"`[^`]+`",
             r";\s*(cat|ls|id|uname|wget|curl|rm|sh|bash|echo|cd|chmod|"
             r"reboot|ping|nc)\b")),
    Rule("HG-SQL-001", "sql_injection_attempt", 80,
         "SQL injection indicator",
         _rx(r"'\s*(or|and)\s+['\"\d]", r"\bor\s+1\s*=\s*1\b",
             r"\bunion\s+(all\s+)?select\b",
             r";\s*(drop|delete|insert|update|alter)\s",
             r"\b(sleep|benchmark)\s*\(\s*\d", r"\binformation_schema\b",
             r"'\s*--", r"\bwaitfor\s+delay\b")),
    Rule("HG-TRAV-001", "path_traversal_attempt", 75,
         "directory traversal or system file path",
         _rx(r"\.\./", r"\.\.\\", r"/etc/(passwd|shadow)\b",
             r"\bboot\.ini\b")),
    Rule("HG-XSS-001", "xss_attempt", 50,
         "script injection indicator",
         _rx(r"<\s*script", r"javascript:", r"\bon(error|load)\s*=")),
)

SENSITIVE_PATHS = (
    "/login", "/admin", "/admin/login", "/wp-login.php", "/phpmyadmin",
    "/manager/html", "/.env", "/hnap1", "/cgi-bin", "/boaform",
    "/setup.cgi", "/config",
)

MQTT_BROAD_FILTERS = ("#", "$sys/#", "+/#")

CREDENTIAL_RX = re.compile(
    r"(username=|password=|password_len=|admin:admin|root:root)", re.I)


@dataclass
class History:
    """Recent activity from the same source IP, counted by the store."""
    credential_events: int = 0
    events: int = 0
    violations: int = 0


@dataclass
class Detection:
    attack_type: str = "unknown"
    risk_score: int = 10
    severity: str = "low"
    rule_ids: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def severity_for(risk: int) -> str:
    if risk >= 90:
        return "critical"
    if risk >= 70:
        return "high"
    if risk >= 40:
        return "medium"
    return "low"


_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _variants(text: str) -> list[str]:
    """Raw, percent-decoded and \\xNN-decoded forms, so encoding a payload
    does not hide it from the rules."""
    forms = {text}
    decoded = unquote_plus(text)
    forms.add(decoded)
    forms.add(unquote_plus(decoded))            # double encoding
    for form in list(forms):
        forms.add(_HEX_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), form))
    return list(forms)


def evaluate(event: dict, history: History, settings: Settings) -> Detection:
    protocol = (event.get("protocol") or "").upper()
    endpoint = event.get("endpoint") or ""
    method = (event.get("method") or "").upper()
    payload = event.get("payload") or ""

    hits: list[tuple[str, str, int, str]] = []

    def hit(rule_id, attack_type, risk, reason):
        hits.append((rule_id, attack_type, risk, reason))

    # For MQTT/Telnet the endpoint is a topic or a fixed label, but an
    # attacker controls topics too, so both fields are always inspected.
    texts = _variants(endpoint) + _variants(payload)

    for rule in CONTENT_RULES:
        if any(p.search(t) for p in rule.patterns for t in texts):
            hit(rule.rule_id, rule.attack_type, rule.risk, rule.reason)

    is_credential = CREDENTIAL_RX.search(payload) is not None
    if is_credential:
        hit("HG-CRED-001", "credential_attempt", 60,
            "credentials were submitted to the decoy service")

    if protocol == "HTTP":
        path = endpoint.lower().split("?", 1)[0].rstrip("/") or "/"
        if any(path == p or path.startswith(p + "/") for p in SENSITIVE_PATHS):
            hit("HG-HTTP-PATH-001", "suspicious_login_activity", 40,
                "request for an administrative or commonly probed path")

    if protocol == "MQTT" and method == "SUBSCRIBE":
        filters = payload.lower().removeprefix("filters=").split(",")
        if any(f in MQTT_BROAD_FILTERS for f in filters):
            hit("HG-MQTT-SUB-001", "mqtt_wildcard_subscription", 55,
                "subscription to every topic (broker reconnaissance)")

    if protocol == "TELNET" and method == "COMMAND":
        hit("HG-TELNET-CMD-001", "telnet_command", 50,
            "command entered in the decoy shell after login")

    is_violation = method == "MALFORMED"
    if is_violation:
        hit("HG-PROTO-001", "protocol_violation", 30,
            "malformed or non-protocol traffic on the service port")

    if method == "TCP":
        hit("HG-SCAN-001", "connection_probe", 10,
            "connection opened without protocol interaction")

    # Correlation rules count this event plus recent ones from the same IP.
    if is_credential and history.credential_events + 1 >= settings.brute_threshold:
        hit("HG-BRUTE-001", "brute_force_attempt", 85,
            f"{history.credential_events + 1} credential attempts from this "
            f"source within {settings.brute_window_s}s")

    if is_violation and history.violations + 1 >= settings.violation_threshold:
        hit("HG-VIOL-001", "repeated_protocol_violations", 65,
            f"{history.violations + 1} protocol violations from this source "
            f"within {settings.violation_window_s}s")

    if history.events + 1 >= settings.rate_threshold:
        hit("HG-RATE-001", "high_event_rate", 70,
            f"{history.events + 1} events from this source within "
            f"{settings.rate_window_s}s")

    if not hits:
        return Detection()

    hits.sort(key=lambda h: -h[2])              # stable: rule order on ties
    top = hits[0]
    return Detection(
        attack_type=top[1],
        risk_score=top[2],
        severity=severity_for(top[2]),
        rule_ids=[h[0] for h in hits],
        reasons=[h[3] for h in hits],
    )


def rule_catalogue() -> list[dict]:
    """Static description of every rule, for documentation and the API."""
    rows = [
        {"rule_id": r.rule_id, "attack_type": r.attack_type, "risk": r.risk,
         "reason": r.reason}
        for r in CONTENT_RULES
    ]
    rows += [
        {"rule_id": "HG-CRED-001", "attack_type": "credential_attempt",
         "risk": 60, "reason": "credentials submitted to a decoy service"},
        {"rule_id": "HG-HTTP-PATH-001", "attack_type": "suspicious_login_activity",
         "risk": 40, "reason": "administrative or commonly probed HTTP path"},
        {"rule_id": "HG-MQTT-SUB-001", "attack_type": "mqtt_wildcard_subscription",
         "risk": 55, "reason": "MQTT subscription to every topic"},
        {"rule_id": "HG-TELNET-CMD-001", "attack_type": "telnet_command",
         "risk": 50, "reason": "command entered in the decoy Telnet shell"},
        {"rule_id": "HG-PROTO-001", "attack_type": "protocol_violation",
         "risk": 30, "reason": "malformed or non-protocol traffic"},
        {"rule_id": "HG-SCAN-001", "attack_type": "connection_probe",
         "risk": 10, "reason": "connection without protocol interaction"},
        {"rule_id": "HG-BRUTE-001", "attack_type": "brute_force_attempt",
         "risk": 85, "reason": "repeated credential attempts (threshold)"},
        {"rule_id": "HG-VIOL-001", "attack_type": "repeated_protocol_violations",
         "risk": 65, "reason": "repeated protocol violations (threshold)"},
        {"rule_id": "HG-RATE-001", "attack_type": "high_event_rate",
         "risk": 70, "reason": "high event rate from one source (threshold)"},
    ]
    return rows
