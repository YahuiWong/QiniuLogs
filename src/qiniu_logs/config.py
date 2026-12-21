"""Settings loading: .env file + environment variables + CLI overrides."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from .classify import DEFAULT_GATE_CLASSES

DEFAULT_THRESHOLD = 50
DEFAULT_MIN_SCORE = 40
# CDN log timestamps are +0800 and the log "day" boundary follows the CDN clock.
LOG_TZ = "Asia/Shanghai"

_SPLIT_RE = re.compile(r"[;,\s]+")


class ConfigError(RuntimeError):
    """Missing or invalid configuration."""


@dataclass(frozen=True)
class Settings:
    access_key: str
    secret_key: str
    domains: list[str]
    threshold: int = DEFAULT_THRESHOLD
    min_score: int = DEFAULT_MIN_SCORE
    gate_classes: tuple[str, ...] = DEFAULT_GATE_CLASSES
    out_dir: Path = Path("out")

    @classmethod
    def load(cls, env_file: str | Path | None = None, **overrides) -> Settings:
        """Build settings from .env (cwd) + env vars; non-None overrides win.

        Values are stripped — a trailing space/newline in .env must not
        corrupt the key pair (a classic 401 BadToken source).
        """
        load_dotenv(env_file or (Path.cwd() / ".env"), override=False)

        vals = {k: v for k, v in overrides.items() if v is not None}
        ak = (vals.get("access_key") or os.getenv("QINIU_ACCESS_KEY") or "").strip()
        sk = (vals.get("secret_key") or os.getenv("QINIU_SECRET_KEY") or "").strip()
        domains = [
            d
            for d in _SPLIT_RE.split(vals.get("domains") or os.getenv("QINIU_DOMAINS") or "")
            if d
        ]
        threshold = int(
            vals.get("threshold") or os.getenv("QINIU_THRESHOLD") or DEFAULT_THRESHOLD
        )
        min_score = int(
            vals.get("min_score") or os.getenv("QINIU_MIN_SCORE") or DEFAULT_MIN_SCORE
        )
        classes_raw = vals.get("gate_classes") or os.getenv("QINIU_GATE_CLASSES") or ""
        gate_classes = tuple(
            c for c in _SPLIT_RE.split(classes_raw) if c
        ) or DEFAULT_GATE_CLASSES
        out_dir = Path(vals.get("out_dir") or os.getenv("QINIU_OUT_DIR") or "out")

        problems = []
        if not ak:
            problems.append("QINIU_ACCESS_KEY is empty")
        if not sk:
            problems.append("QINIU_SECRET_KEY is empty")
        if not domains:
            problems.append("QINIU_DOMAINS is empty")
        if problems:
            raise ConfigError(
                "; ".join(problems)
                + " — set them in .env (see .env.example) or pass the CLI flags"
            )
        return cls(
            access_key=ak,
            secret_key=sk,
            domains=domains,
            threshold=threshold,
            min_score=min_score,
            gate_classes=gate_classes,
            out_dir=out_dir,
        )