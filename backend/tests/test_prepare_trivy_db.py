import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.workers.prepare_trivy_db import cached_database_is_usable


class PrepareTrivyDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.cache = Path(self.directory.name)
        (self.cache / "db").mkdir()
        (self.cache / "db" / "trivy.db").write_bytes(b"0" * 1_000_000)
        self.now = datetime(2026, 12, 13, tzinfo=UTC)

    def tearDown(self):
        self.directory.cleanup()

    def write_metadata(self, updated_at: datetime) -> None:
        (self.cache / "db" / "metadata.json").write_text(
            json.dumps({"UpdatedAt": updated_at.isoformat()}), encoding="utf-8"
        )

    def test_recent_database_can_be_used_when_refresh_fails(self):
        self.write_metadata(self.now - timedelta(days=6))
        self.assertTrue(cached_database_is_usable(self.cache, now=self.now))

    def test_stale_database_cannot_be_used_when_refresh_fails(self):
        self.write_metadata(self.now - timedelta(days=8))
        self.assertFalse(cached_database_is_usable(self.cache, now=self.now))

    def test_missing_or_too_small_database_is_rejected(self):
        self.write_metadata(self.now - timedelta(days=1))
        (self.cache / "db" / "trivy.db").write_bytes(b"incomplete")
        self.assertFalse(cached_database_is_usable(self.cache, now=self.now))


if __name__ == "__main__":
    unittest.main()
