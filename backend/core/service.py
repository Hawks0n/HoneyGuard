"""Application logic behind every API endpoint. Framework-independent: the
FastAPI app and the dependency-free lite server both call these methods."""
from __future__ import annotations

import hmac
import logging
import time
from datetime import timedelta

from backend.config import Settings
from backend.core import chain, detection
from backend.core.canonical import (
    format_timestamp, parse_timestamp, utc_now_text)
from backend.core.store import Store, event_to_dict
from backend.schemas import EventIn, EventQuery, HeartbeatIn

log = logging.getLogger("honeyguard")

KNOWN_PROTOCOLS = ("HTTP", "TELNET", "MQTT")
NODE_ONLINE_SECONDS = 180


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details

    def body(self) -> dict:
        error = {"code": self.code, "message": self.message}
        if self.details is not None:
            error["details"] = self.details
        return {"error": error}


def _public_event(row, duplicate: bool = False) -> dict:
    data = event_to_dict(row)
    data["timestamp"] = data["received_at"]
    data["duplicate"] = duplicate
    return data


class HoneyguardService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.store = Store(settings.db_path)
        self.started = time.monotonic()
        if not settings.device_token:
            log.warning("HONEYGUARD_DEVICE_TOKEN is not set: any host that "
                        "can reach this backend can submit events")
        if not settings.admin_token:
            log.warning("HONEYGUARD_ADMIN_TOKEN is not set: any host that "
                        "can reach this backend can read events and the "
                        "dashboard")
        if not settings.checkpoint_key:
            log.warning("HONEYGUARD_CHECKPOINT_KEY is not set: chain "
                        "checkpoints are unsigned")

    # ------------------------------------------------------------- auth

    def require_device(self, token: str | None) -> None:
        expected = self.settings.device_token
        if not expected:
            return
        if not token or not hmac.compare_digest(
                token.encode(), expected.encode()):
            log.warning("rejected event submission: bad device token")
            raise ApiError(401, "unauthorized",
                           "a valid X-Device-Token header is required")

    def require_admin(self, authorization: str | None) -> None:
        expected = self.settings.admin_token
        if not expected:
            return
        supplied = ""
        if authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        if not supplied or not hmac.compare_digest(
                supplied.encode(), expected.encode()):
            raise ApiError(401, "unauthorized",
                           "a valid 'Authorization: Bearer' token is required")

    # ----------------------------------------------------------- ingest

    def ingest(self, event: EventIn) -> tuple[int, dict]:
        fields = event.model_dump()
        fields["client_event_id"] = fields.pop("event_id")

        with self.store.write() as conn:
            existing = self.store.find_duplicate(
                conn, fields["node_id"], fields["client_event_id"])
            if existing is not None:
                return 200, _public_event(existing, duplicate=True)

            fields["received_at"] = utc_now_text()
            history = self.store.recent_counts(
                conn, fields["source_ip"], fields["received_at"], self.settings)
            result = detection.evaluate(fields, history, self.settings)
            fields.update(
                attack_type=result.attack_type, risk_score=result.risk_score,
                severity=result.severity, rule_ids=result.rule_ids,
                reasons=result.reasons)

            row = self.store.append_event(conn, fields)

            every = self.settings.checkpoint_every
            if every:
                index = conn.execute(
                    "SELECT MAX(block_index) FROM chain_blocks").fetchone()[0]
                if index % every == 0:
                    self.store.add_checkpoint(
                        conn, self.settings.checkpoint_key,
                        self.settings.checkpoint_file)

        log.info("event %s %s from %s: %s (risk %s)", row["id"],
                 row["protocol"], row["source_ip"], row["attack_type"],
                 row["risk_score"])
        return 201, _public_event(row)

    def heartbeat(self, beat: HeartbeatIn) -> dict:
        now = utc_now_text()
        with self.store.write() as conn:
            conn.execute(
                "INSERT INTO nodes (node_id, last_seen, ip, uptime_s, services,"
                " dropped_events, firmware) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(node_id) DO UPDATE SET last_seen=excluded.last_seen,"
                " ip=excluded.ip, uptime_s=excluded.uptime_s,"
                " services=excluded.services,"
                " dropped_events=excluded.dropped_events,"
                " firmware=excluded.firmware",
                (beat.node_id, now, beat.ip, beat.uptime_s, beat.services,
                 beat.dropped_events, beat.firmware))
        return {"status": "ok", "received_at": now}

    # ---------------------------------------------------------- queries

    @staticmethod
    def _filters(q: EventQuery) -> tuple[str, list]:
        clauses, params = [], []

        def add(sql, value):
            clauses.append(sql)
            params.append(value)

        if q.protocol:
            add("protocol = ?", q.protocol)
        if q.service:
            add("service = ?", q.service.lower())
        if q.attack_type:
            add("attack_type = ?", q.attack_type)
        if q.severity:
            add("severity = ?", q.severity)
        if q.min_risk is not None:
            add("risk_score >= ?", q.min_risk)
        if q.source_ip:
            add("source_ip = ?", q.source_ip)
        if q.since:
            add("received_at >= ?", q.since)
        if q.until:
            add("received_at <= ?", q.until)
        if q.q:
            needle = (q.q.replace("\\", "\\\\").replace("%", "\\%")
                      .replace("_", "\\_"))
            clauses.append("(payload LIKE ? ESCAPE '\\' OR endpoint LIKE ? "
                           "ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\')")
            params += [f"%{needle}%"] * 3
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    def list_events(self, q: EventQuery) -> dict:
        where, params = self._filters(q)
        with self.store.read() as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM events" + where, params).fetchone()[0]
            rows = conn.execute(
                "SELECT * FROM events" + where +
                " ORDER BY id DESC LIMIT ? OFFSET ?",
                params + [q.limit, q.skip]).fetchall()
        return {"items": [_public_event(r) for r in rows], "total": total,
                "skip": q.skip, "limit": q.limit}

    def get_event(self, event_id: int) -> dict:
        with self.store.read() as conn:
            row = conn.execute(
                "SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            if row is None:
                raise ApiError(404, "not_found", "Attack not found")
            block = conn.execute(
                "SELECT * FROM chain_blocks WHERE event_id=? AND block_index>0",
                (event_id,)).fetchone()
        data = _public_event(row)
        if block is None:
            data["block"] = None
            data["integrity"] = {
                "valid": False, "detail": "no block commits to this event"}
        else:
            data["block"] = dict(block)
            matches = chain.event_hash(row) == block["event_hash"]
            data["integrity"] = {
                "valid": matches,
                "detail": ("event matches the content committed in its block"
                           if matches else
                           "event differs from the content committed in "
                           "its block")}
        return data

    def stats(self) -> dict:
        with self.store.read() as conn:
            total, high, average, last = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(risk_score >= 70), 0), "
                "COALESCE(AVG(risk_score), 0), MAX(received_at) FROM events"
            ).fetchone()
            blocks = conn.execute(
                "SELECT COUNT(*) FROM chain_blocks").fetchone()[0]
            verdict = chain.verify_chain(
                conn, self.settings.checkpoint_key,
                self.settings.checkpoint_file)
        return {
            "total_attacks": total,
            "high_risk_attacks": high,
            "average_risk_score": round(float(average), 2),
            "blockchain_valid": verdict["valid"],
            "integrity_failures": len(verdict["failures"]),
            "total_blocks": blocks,
            "last_event_at": last,
        }

    def _grouped(self, column: str, label: str) -> list[dict]:
        with self.store.read() as conn:
            rows = conn.execute(
                f"SELECT {column} AS k, COUNT(*) AS c FROM events "
                f"GROUP BY {column} ORDER BY c DESC, k ASC").fetchall()
        return [{label: r["k"], "count": r["c"]} for r in rows]

    def protocols(self) -> list[dict]:
        return self._grouped("protocol", "protocol")

    def attack_types(self) -> list[dict]:
        return self._grouped("attack_type", "attack_type")

    def severity_distribution(self) -> dict:
        counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for row in self._grouped("severity", "severity"):
            counts[row["severity"]] = row["count"]
        return counts

    def risk_distribution(self) -> dict:
        with self.store.read() as conn:
            low, medium, high = conn.execute(
                "SELECT COALESCE(SUM(risk_score < 30), 0), "
                "COALESCE(SUM(risk_score >= 30 AND risk_score < 70), 0), "
                "COALESCE(SUM(risk_score >= 70), 0) FROM events").fetchone()
        return {"low": low, "medium": medium, "high": high}

    def recent(self, limit: int) -> list[dict]:
        with self.store.read() as conn:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
        return [_public_event(r) for r in rows]

    def timeline(self, bucket: str) -> list[dict]:
        expr = ("substr(received_at, 1, 10)" if bucket == "day"
                else "substr(received_at, 1, 13) || ':00Z'")
        with self.store.read() as conn:
            rows = conn.execute(
                f"SELECT {expr} AS d, COUNT(*) AS c FROM events "
                f"GROUP BY d ORDER BY d ASC").fetchall()
        return [{"date": r["d"], "count": r["c"]} for r in rows]

    def top_sources(self, limit: int) -> list[dict]:
        with self.store.read() as conn:
            rows = conn.execute(
                "SELECT source_ip, COUNT(*) AS c, MAX(risk_score) AS m, "
                "MAX(received_at) AS last FROM events GROUP BY source_ip "
                "ORDER BY c DESC, source_ip ASC LIMIT ?", (limit,)).fetchall()
        return [{"source_ip": r["source_ip"], "count": r["c"],
                 "max_risk": r["m"], "last_seen": r["last"]} for r in rows]

    def status(self) -> dict:
        """What is known about the system right now. A service is listed as
        'reported by node' only if a node heartbeat says it is enabled; the
        backend cannot probe the ESP32's ports itself."""
        now = parse_timestamp(utc_now_text())
        cutoff = format_timestamp(now - timedelta(seconds=NODE_ONLINE_SECONDS))
        with self.store.read() as conn:
            nodes = [dict(r) for r in conn.execute(
                "SELECT * FROM nodes ORDER BY node_id")]
            per_protocol = {r["protocol"]: r for r in conn.execute(
                "SELECT protocol, COUNT(*) AS c, MAX(received_at) AS last "
                "FROM events GROUP BY protocol")}
        enabled: set[str] = set()
        for node in nodes:
            node["online"] = node["last_seen"] >= cutoff
            if node["online"] and node["services"]:
                enabled.update(node["services"].upper().split(","))
        names = list(KNOWN_PROTOCOLS) + sorted(
            set(per_protocol) - set(KNOWN_PROTOCOLS))
        services = []
        for name in names:
            row = per_protocol.get(name)
            services.append({
                "protocol": name,
                "reported_enabled": name in enabled,
                "events": row["c"] if row else 0,
                "last_event_at": row["last"] if row else None,
            })
        return {
            "backend": {"status": "online",
                        "uptime_s": int(time.monotonic() - self.started)},
            "nodes": nodes,
            "services": services,
            "node_online_window_s": NODE_ONLINE_SECONDS,
        }

    def nodes(self) -> list[dict]:
        return self.status()["nodes"]

    # ------------------------------------------------------------ chain

    def verify(self) -> dict:
        with self.store.read() as conn:
            verdict = chain.verify_chain(
                conn, self.settings.checkpoint_key,
                self.settings.checkpoint_file)
        verdict["checked_at"] = utc_now_text()
        verdict["message"] = (
            "Hash chain integrity verified" if verdict["valid"]
            else "Hash chain integrity check failed")
        if not verdict["valid"]:
            log.warning("integrity check failed: %s",
                        [f["code"] for f in verdict["failures"]][:10])
        return verdict

    def blocks(self, skip: int, limit: int) -> dict:
        with self.store.read() as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM chain_blocks").fetchone()[0]
            rows = conn.execute(
                "SELECT * FROM chain_blocks ORDER BY block_index ASC "
                "LIMIT ? OFFSET ?", (limit, skip)).fetchall()
        return {"items": [dict(r) for r in rows], "total": total,
                "skip": skip, "limit": limit}

    def checkpoints(self) -> list[dict]:
        with self.store.read() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM checkpoints ORDER BY id DESC LIMIT 200")]

    def create_checkpoint(self) -> dict:
        with self.store.write() as conn:
            return self.store.add_checkpoint(
                conn, self.settings.checkpoint_key,
                self.settings.checkpoint_file)

    # ----------------------------------------------------------- system

    def health(self) -> dict:
        return {"status": "healthy"}

    def ready(self) -> dict:
        try:
            with self.store.read() as conn:
                version = conn.execute(
                    "SELECT value FROM meta WHERE key='schema_version'"
                ).fetchone()
                blocks = conn.execute(
                    "SELECT COUNT(*) FROM chain_blocks").fetchone()[0]
        except Exception as exc:        # noqa: BLE001 - reported to caller
            raise ApiError(503, "not_ready", f"database unavailable: {exc}")
        if version is None or blocks == 0:
            raise ApiError(503, "not_ready",
                           "database is not initialised (no genesis block)")
        return {"status": "ready", "schema_version": version["value"]}

    def rules(self) -> dict:
        s = self.settings
        return {
            "rules": detection.rule_catalogue(),
            "thresholds": {
                "brute_force": {"count": s.brute_threshold,
                                "window_s": s.brute_window_s},
                "event_rate": {"count": s.rate_threshold,
                               "window_s": s.rate_window_s},
                "protocol_violations": {"count": s.violation_threshold,
                                        "window_s": s.violation_window_s},
            },
            "severity_bands": {"critical": ">= 90", "high": "70-89",
                               "medium": "40-69", "low": "< 40"},
        }
