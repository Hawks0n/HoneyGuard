"""Request / response models shared by the FastAPI app and the lite server."""
from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.core.canonical import format_timestamp, parse_timestamp

Severity = Literal["low", "medium", "high", "critical"]


class EventIn(BaseModel):
    """One honeypot event, as sent by the ESP32 firmware to POST /attacks."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    node_id: str = Field(min_length=1, max_length=100,
                         pattern=r"^[A-Za-z0-9._:-]+$")
    source_ip: str = Field(min_length=1, max_length=45)
    protocol: str = Field(min_length=1, max_length=20,
                          pattern=r"^[A-Za-z0-9_-]+$")
    service: str = Field(min_length=1, max_length=50,
                         pattern=r"^[A-Za-z0-9_-]+$")
    endpoint: str | None = Field(default=None, max_length=255)
    method: str | None = Field(default=None, max_length=20,
                               pattern=r"^[A-Za-z0-9_-]+$")
    payload: str | None = Field(default=None, max_length=4096)
    # Set by the device so a retried delivery is not stored twice.
    event_id: str | None = Field(default=None, min_length=1, max_length=64,
                                 pattern=r"^[A-Za-z0-9._:-]+$")

    @field_validator("source_ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("source_ip must be an IPv4 or IPv6 address") from exc

    @field_validator("protocol")
    @classmethod
    def _upper(cls, value: str) -> str:
        return value.upper()

    @field_validator("service")
    @classmethod
    def _lower(cls, value: str) -> str:
        return value.lower()

    @field_validator("endpoint", "payload")
    @classmethod
    def _no_nul(cls, value: str | None) -> str | None:
        if value is not None and "\x00" in value:
            raise ValueError("NUL characters are not allowed")
        return value


class HeartbeatIn(BaseModel):
    """Periodic status report from a honeypot node. Not part of the chain."""
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(min_length=1, max_length=100,
                         pattern=r"^[A-Za-z0-9._:-]+$")
    uptime_s: int = Field(ge=0, le=2**40)
    ip: str | None = Field(default=None, max_length=45)
    services: str | None = Field(default=None, max_length=64,
                                 pattern=r"^[a-z0-9,_-]*$")
    dropped_events: int = Field(default=0, ge=0, le=2**40)
    firmware: str | None = Field(default=None, max_length=32)

    @field_validator("ip")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("ip must be an IPv4 or IPv6 address") from exc


class EventOut(BaseModel):
    id: int
    event_uid: str
    node_id: str
    source_ip: str
    protocol: str
    service: str
    endpoint: str | None
    method: str | None
    payload: str | None
    client_event_id: str | None
    received_at: str
    # Same value as received_at; kept for clients of the previous API.
    timestamp: str
    attack_type: str
    risk_score: int
    severity: Severity
    rule_ids: list[str]
    reasons: list[str]
    block_hash: str | None
    duplicate: bool = False


class EventPage(BaseModel):
    items: list[EventOut]
    total: int
    skip: int
    limit: int


class EventQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skip: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=500)
    protocol: str | None = Field(default=None, max_length=20)
    service: str | None = Field(default=None, max_length=50)
    attack_type: str | None = Field(default=None, max_length=100)
    severity: Severity | None = None
    min_risk: int | None = Field(default=None, ge=0, le=100)
    source_ip: str | None = Field(default=None, max_length=45)
    since: str | None = Field(default=None, max_length=40)
    until: str | None = Field(default=None, max_length=40)
    q: str | None = Field(default=None, max_length=100)

    @field_validator("since", "until")
    @classmethod
    def _timestamp(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        try:
            return format_timestamp(parse_timestamp(value))
        except ValueError as exc:
            raise ValueError("must be an ISO 8601 date-time") from exc

    @field_validator("protocol")
    @classmethod
    def _upper(cls, value: str | None) -> str | None:
        return value.upper() if value else None


class PageQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    skip: int = Field(default=0, ge=0)
    limit: int = Field(default=100, ge=1, le=500)


class LimitQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=10, ge=1, le=100)


class TimelineQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucket: Literal["day", "hour"] = "day"
