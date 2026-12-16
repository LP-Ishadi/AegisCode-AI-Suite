"""Prepare Trivy's shared vulnerability database before accepting scan jobs."""

import json
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

MAX_CACHE_AGE = timedelta(days=7)
MIN_DATABASE_BYTES = 1_000_000


def cached_database_is_usable(
    cache_dir: Path, *, now: datetime | None = None
) -> bool:
    """Accept a refresh fallback only when a recent, intact DB already exists."""
    database = cache_dir / "db" / "trivy.db"
    metadata = cache_dir / "db" / "metadata.json"
    try:
        if database.stat().st_size < MIN_DATABASE_BYTES:
            return False
        raw = json.loads(metadata.read_text(encoding="utf-8"))
        updated_at = datetime.fromisoformat(str(raw["UpdatedAt"]).replace("Z", "+00:00"))
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False
    if updated_at.tzinfo is None:
        return False
    age = (now or datetime.now(UTC)) - updated_at.astimezone(UTC)
    return timedelta(0) <= age <= MAX_CACHE_AGE


def main() -> int:
    cache_dir = Path(os.environ.get("TRIVY_CACHE_DIR", "/cache/trivy"))
    command = [
        "trivy",
        "image",
        "--download-db-only",
        "--no-progress",
        "--cache-backend",
        "fs",
        "--disable-telemetry",
        "--timeout",
        "3m",
    ]
    completed = subprocess.run(command, check=False)
    if completed.returncode == 0:
        print("Trivy vulnerability database is ready.", flush=True)
        return 0
    if cached_database_is_usable(cache_dir):
        print(
            "Trivy database refresh failed; using the existing database "
            "because it is no more than 7 days old.",
            flush=True,
        )
        return 0
    print(
        "Trivy database refresh failed and no recent usable database is available.",
        flush=True,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
