import asyncio
import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app.models.dispatch import ScanMetadata, ScanResult
from app.models.schemas import Finding, Severity
from app.services.adapter_errors import AdapterError
from app.services.repository_snapshot import RepositorySnapshotProvider, Snapshot
from app.services.scan_pipeline import ScannerPipeline
from app.services.scanner_suite import (
    ScannerSuite,
    bounded_findings,
    image_references,
    parse_semgrep,
    parse_trivy_image,
    parse_trufflehog,
    run_command,
    semgrep_rule_messages,
)


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        (self.root / "Dockerfile").write_text("FROM python:3.12 AS base\nFROM base\n")
        (self.root / "app.py").write_text("print('hello')\n")
        self.snapshot = Snapshot(self.root, frozenset({"Dockerfile", "app.py"}), "a" * 40)

    def tearDown(self):
        self.directory.cleanup()

    def test_scanner_command_uses_cleaned_cache_volume_scratch(self):
        with tempfile.TemporaryDirectory() as cache:
            with patch("app.services.scanner_suite.SCRATCH_ROOT", Path(cache)):
                output = asyncio.run(
                    run_command([sys.executable, "-c", "import os; print(os.environ['TMPDIR'])"])
                )
            scratch_path = Path(output.decode().strip())
            self.assertEqual(scratch_path.parent, Path(cache))
            self.assertFalse(scratch_path.exists())

    def test_immutable_snapshot_from_git_blobs(self):
        metadata = ScanMetadata.model_construct(
            github_repository_id=10,
            installation_id=20,
            repository_full_name="owner/repo",
            commit_sha="a" * 40,
        )
        provider = RepositorySnapshotProvider(authorize=lambda _: {})
        calls = []

        async def request(method, path, token):
            calls.append(path)
            if path == "/repositories/10":
                return {"id": 10, "full_name": "owner/repo"}
            if "/git/trees/" in path:
                return {
                    "truncated": False,
                    "tree": [
                        {
                            "path": "app.py",
                            "type": "blob",
                            "mode": "100644",
                            "sha": "b" * 40,
                            "size": 7,
                        }
                    ],
                }
            return {"encoding": "base64", "content": base64.b64encode(b"print()").decode()}

        provider.api.installation_token = lambda _: asyncio.sleep(0, result="token")
        provider.api.request = request
        snapshot = asyncio.run(provider.fetch_into(metadata, self.root))
        self.assertEqual((self.root / "app.py").read_bytes(), b"print()")
        self.assertEqual(snapshot.commit_sha, metadata.commit_sha)
        self.assertTrue(any(metadata.commit_sha in path for path in calls))

    def test_snapshot_rejects_symlinks(self):
        metadata = ScanMetadata.model_construct(
            github_repository_id=10,
            installation_id=20,
            repository_full_name="owner/repo",
            commit_sha="a" * 40,
        )
        provider = RepositorySnapshotProvider(authorize=lambda _: {})

        async def request(method, path, token):
            if path == "/repositories/10":
                return {"id": 10, "full_name": "owner/repo"}
            return {
                "truncated": False,
                "tree": [
                    {"path": "link", "type": "blob", "mode": "120000", "sha": "b" * 40, "size": 3}
                ],
            }

        provider.api.installation_token = lambda _: asyncio.sleep(0, result="token")
        provider.api.request = request
        with self.assertRaises(AdapterError):
            asyncio.run(provider.fetch_into(metadata, self.root))

    def test_snapshot_bounds_blob_download_concurrency_for_slow_links(self):
        metadata = ScanMetadata.model_construct(
            github_repository_id=10,
            installation_id=20,
            repository_full_name="owner/repo",
            commit_sha="a" * 40,
        )
        provider = RepositorySnapshotProvider(authorize=lambda _: {})
        active = 0
        peak = 0

        async def request(method, path, token):
            nonlocal active, peak
            if path == "/repositories/10":
                return {"id": 10, "full_name": "owner/repo"}
            if "/git/trees/" in path:
                return {
                    "truncated": False,
                    "tree": [
                        {
                            "path": f"file-{number}.txt",
                            "type": "blob",
                            "mode": "100644",
                            "sha": f"{number:040x}",
                            "size": 1,
                        }
                        for number in range(1, 7)
                    ],
                }
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0)
            active -= 1
            return {"encoding": "base64", "content": base64.b64encode(b"x").decode()}

        provider.api.installation_token = lambda _: asyncio.sleep(0, result="token")
        provider.api.request = request

        snapshot = asyncio.run(provider.fetch_into(metadata, self.root))

        self.assertEqual(len(snapshot.paths), 6)
        self.assertEqual(peak, 3)

    def test_secret_value_is_not_persisted_in_finding(self):
        item = {
            "DetectorName": "Generic",
            "Raw": "TOP_SECRET_VALUE",
            "SourceMetadata": {
                "Data": {"Filesystem": {"file": str(self.root / "app.py"), "line": 1}}
            },
        }
        findings = parse_trufflehog(json.dumps(item).encode() + b"\n", self.snapshot)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("TOP_SECRET_VALUE", findings[0].message)
        self.assertIn("unverified", findings[0].message)

    def test_semgrep_uses_static_rule_explanation(self):
        data = {
            "results": [
                {
                    "check_id": "opt.aegis.rules.aegis.python-pickle-deserialization",
                    "path": str(self.root / "app.py"),
                    "start": {"line": 1},
                    "extra": {
                        "severity": "ERROR",
                        "message": "UNTRUSTED_SOURCE_CONTENT",
                    },
                }
            ]
        }
        rules = Path(__file__).resolve().parents[1] / "rules" / "aegis.yaml"
        semgrep_rule_messages.cache_clear()
        with patch("app.services.scanner_suite.RULES", rules):
            findings = parse_semgrep(data, self.snapshot)
        semgrep_rule_messages.cache_clear()
        self.assertIn("Pickle", findings[0].message)
        self.assertNotIn("UNTRUSTED_SOURCE_CONTENT", findings[0].message)

    def test_image_findings_map_to_dockerfile_line(self):
        self.assertEqual(image_references(self.snapshot), [("Dockerfile", 1, "python:3.12")])
        data = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-123", "PkgName": "openssl", "Severity": "CRITICAL"}
                    ]
                }
            ],
        }
        result = parse_trivy_image(data, "Dockerfile", 1, "python:3.12")
        self.assertEqual((result[0].file_path, result[0].line), ("Dockerfile", 1))

    def test_image_registry_cannot_target_internal_services(self):
        blocked = (
            "backend:8000/private",
            "127.0.0.1:5000/app",
            "localhost/app",
            "evil.example/app",
        )
        for reference in blocked:
            (self.root / "Dockerfile").write_text(f"FROM {reference}\n")
            with self.assertRaises(AdapterError):
                image_references(self.snapshot)
        (self.root / "Dockerfile").write_text("FROM ghcr.io/example/app:1\n")
        self.assertEqual(image_references(self.snapshot)[0][2], "ghcr.io/example/app:1")

    def test_findings_are_deduplicated_and_bounded_by_severity(self):
        findings = [
            Finding(
                rule_id=f"rule-{number}",
                file_path="app.py",
                line=number + 1,
                severity="low",
                message="Low priority finding.",
            )
            for number in range(501)
        ]
        critical = findings[-1].model_copy(
            update={"severity": Severity.critical, "message": "Critical finding."}
        )
        duplicate = findings[0].model_copy(update={"severity": Severity.info})

        retained, omitted = bounded_findings([*findings, duplicate, critical])

        self.assertEqual(len(retained), 500)
        self.assertEqual(omitted, 1)
        self.assertEqual(retained[0], critical)
        self.assertEqual(len({(item.rule_id, item.file_path, item.line) for item in retained}), 500)

    def test_repository_semgrep_ignore_fails_scan(self):
        (self.root / ".semgrepignore").write_text("**/*\n")
        snapshot = Snapshot(self.root, self.snapshot.paths | {".semgrepignore"}, "a" * 40)
        with self.assertRaises(AdapterError) as error:
            asyncio.run(ScannerSuite().scan(snapshot))
        self.assertEqual(error.exception.code, "source_incomplete")

    def test_suite_runs_all_scanners(self):
        async def fake_run(argv, **_):
            if argv[0] == "semgrep":
                return b'{"results": []}'
            if argv[0] == "trufflehog":
                return b""
            return b'{"SchemaVersion": 2, "Results": []}'

        with patch("app.services.scanner_suite.run_command", side_effect=fake_run) as run:
            result = asyncio.run(ScannerSuite().scan(self.snapshot))
        self.assertEqual(result.findings, [])
        self.assertEqual(result.image_scans_total, 1)
        self.assertEqual(result.image_scans_omitted, 0)
        self.assertEqual(run.call_count, 4)
        semgrep_args = next(
            call.args[0] for call in run.call_args_list if call.args[0][0] == "semgrep"
        )
        self.assertIn("--disable-nosem", semgrep_args)
        self.assertIn("--no-git-ignore", semgrep_args)
        trivy_calls = [call for call in run.call_args_list if call.args[0][0] == "trivy"]
        self.assertEqual(len(trivy_calls), 2)
        for call in trivy_calls:
            args = call.args[0]
            self.assertEqual(args[args.index("--cache-backend") + 1], "fs")
            self.assertIn("--skip-db-update", args)

    def test_unavailable_image_scan_is_recorded_without_failing_core_scan(self):
        async def fake_run(argv, **_):
            if argv[0] == "semgrep":
                return b'{"results": []}'
            if argv[0] == "trufflehog":
                return b""
            if argv[:2] == ["trivy", "image"]:
                raise AdapterError("scanner_unavailable", retryable=True)
            return b'{"SchemaVersion": 2, "Results": []}'

        with patch("app.services.scanner_suite.run_command", side_effect=fake_run):
            result = asyncio.run(ScannerSuite().scan(self.snapshot))

        self.assertEqual(result.findings, [])
        self.assertEqual(result.image_scans_total, 1)
        self.assertEqual(result.image_scans_omitted, 1)

    def test_scanner_pipeline_finishes_without_openai_key(self):
        metadata = ScanMetadata.model_construct(commit_sha="a" * 40)
        roots = []

        class FakeSnapshot:
            async def fetch_into(self, metadata, root):
                roots.append(root)
                return Snapshot(root, frozenset({"app.py"}), metadata.commit_sha)

        class FakeScanners:
            async def scan(self, snapshot):
                return ScanResult(findings=[], engine_version="scanner-suite-test")

        pipeline = ScannerPipeline(
            snapshot=FakeSnapshot(), scanners=FakeScanners(), source=object(), engine=object()
        )
        with patch(
            "app.services.scan_pipeline.get_settings",
            return_value=SimpleNamespace(
                ai_scanning_enabled=False, openai_api_key=None, scanner_service_url=None
            ),
        ):
            result = asyncio.run(pipeline.run(metadata))
        self.assertEqual(result.engine_version, "scanner-suite-test")
        self.assertFalse(roots[0].exists())

    def test_scanner_pipeline_records_omitted_finding_count(self):
        metadata = ScanMetadata.model_construct(commit_sha="a" * 40)
        finding = Finding(
            rule_id="test-rule",
            file_path="app.py",
            line=1,
            severity="high",
            message="Test finding.",
        )

        class FakeSnapshot:
            async def fetch_into(self, metadata, root):
                return Snapshot(root, frozenset({"app.py"}), metadata.commit_sha)

        class FakeScanners:
            async def scan(self, snapshot):
                return ScanResult(
                    findings=[finding],
                    findings_omitted=12,
                    engine_version="scanner-suite-test",
                )

        pipeline = ScannerPipeline(
            snapshot=FakeSnapshot(), scanners=FakeScanners(), source=object(), engine=object()
        )
        with patch(
            "app.services.scan_pipeline.get_settings",
            return_value=SimpleNamespace(
                ai_scanning_enabled=False, openai_api_key=None, scanner_service_url=None
            ),
        ):
            result = asyncio.run(pipeline.run(metadata))

        self.assertEqual(result.findings_omitted, 12)
        self.assertEqual(result.coverage[0].reported_findings, 1)
        self.assertEqual(result.coverage[0].omitted_findings, 12)
        self.assertEqual(result.coverage[0].reason, "finding_limit")

    def test_scanner_pipeline_persists_checkpoint_before_completion(self):
        metadata = ScanMetadata.model_construct(commit_sha="a" * 40)
        checkpoint_writer = AsyncMock()
        snapshot = SimpleNamespace(fetch_into=AsyncMock(side_effect=lambda _, root:
            Snapshot(root, frozenset({"app.py"}), metadata.commit_sha)))
        scanners = SimpleNamespace(scan=AsyncMock(return_value=ScanResult(
            findings=[], engine_version="scanner-suite-test"
        )))
        pipeline = ScannerPipeline(snapshot=snapshot, scanners=scanners, graph=None)
        with patch(
            "app.services.scan_pipeline.get_settings",
            return_value=SimpleNamespace(
                ai_scanning_enabled=False, openai_api_key=None, scanner_service_url=None
            ),
        ):
            asyncio.run(pipeline.run(metadata, checkpoint_writer=checkpoint_writer))

        checkpoint_writer.assert_awaited_once()
        checkpoint = checkpoint_writer.await_args.args[0]
        self.assertEqual(checkpoint.version, "scanner-v1")
        self.assertEqual(checkpoint.commit_sha, metadata.commit_sha)
        self.assertEqual(checkpoint.snapshot_paths, ["app.py"])
        self.assertEqual(checkpoint.scanner_result.engine_version, "scanner-suite-test")


if __name__ == "__main__":
    unittest.main()
