"""Environment-based settings. Every value has a safe default for a lab PC."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"


def _int(env, name: str, default: int, low: int, high: int) -> int:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


@dataclass(frozen=True)
class Settings:
    db_path: str = "honeyguard.db"
    # Shared secret the ESP32 sends as X-Device-Token. Empty = not required.
    device_token: str = ""
    # Bearer token for reading events / dashboard. Empty = not required.
    admin_token: str = ""
    # HMAC key for signing chain checkpoints. Empty = unsigned checkpoints.
    checkpoint_key: str = ""
    # Append-only anchor file; keep it on different storage than the DB.
    checkpoint_file: str = ""
    checkpoint_every: int = 25
    cors_origins: tuple[str, ...] = ()
    max_body_bytes: int = 16384
    # Correlation rules (see docs/ARCHITECTURE.md, "Detection rules").
    brute_window_s: int = 60
    brute_threshold: int = 5
    rate_window_s: int = 60
    rate_threshold: int = 20
    violation_window_s: int = 300
    violation_threshold: int = 3


def load_settings(env=None) -> Settings:
    env = os.environ if env is None else env
    origins = tuple(
        o.strip() for o in env.get("HONEYGUARD_CORS_ORIGINS", "").split(",")
        if o.strip()
    )
    return Settings(
        db_path=env.get("HONEYGUARD_DB_PATH", "honeyguard.db"),
        device_token=env.get("HONEYGUARD_DEVICE_TOKEN", ""),
        admin_token=env.get("HONEYGUARD_ADMIN_TOKEN", ""),
        checkpoint_key=env.get("HONEYGUARD_CHECKPOINT_KEY", ""),
        checkpoint_file=env.get("HONEYGUARD_CHECKPOINT_FILE", ""),
        checkpoint_every=_int(env, "HONEYGUARD_CHECKPOINT_EVERY", 25, 0, 100000),
        cors_origins=origins,
        max_body_bytes=_int(env, "HONEYGUARD_MAX_BODY_BYTES", 16384, 1024, 1048576),
        brute_window_s=_int(env, "HONEYGUARD_BRUTE_WINDOW_S", 60, 1, 86400),
        brute_threshold=_int(env, "HONEYGUARD_BRUTE_THRESHOLD", 5, 2, 10000),
        rate_window_s=_int(env, "HONEYGUARD_RATE_WINDOW_S", 60, 1, 86400),
        rate_threshold=_int(env, "HONEYGUARD_RATE_THRESHOLD", 20, 2, 100000),
        violation_window_s=_int(env, "HONEYGUARD_VIOLATION_WINDOW_S", 300, 1, 86400),
        violation_threshold=_int(env, "HONEYGUARD_VIOLATION_THRESHOLD", 3, 2, 10000),
    )


def load_dotenv_if_available() -> None:
    """Read a local .env file when python-dotenv is installed."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv(PROJECT_ROOT / ".env")
