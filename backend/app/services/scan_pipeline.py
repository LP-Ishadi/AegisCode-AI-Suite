"""Injectable source and AI adapters. No repository execution in the API/worker."""

import asyncio
import logging
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Awaitable, Callable, Protocol

from app.core.config import get_settings
from app.models.dispatch import (
    AIStageCheckpoint,
    ScanMetadata,
    ScannerStageCheckpoint,
    ScanResult,
    SourceBundle,
)
from app.models.schemas import ReviewMode
from app.services.adapter_errors import AdapterError
from app.services.ai_scanner import AIScanEngine as AIScanEngine
from app.services.context_review_engine import ContextReviewEngine
from app.services.coverage_ledger import legacy_diff_coverage, scanner_coverage
from app.services.github_source import GitHubSourceProvider as GitHubSourceProvider
from app.services.github_source import SourceUnavailable as SourceUnavailable
from app.services.github_source import authorize_repository
from app.services.graph_context import RemoteGraph
from app.services.remote_scanner import RemoteScannerSuite
from app.services.repository_snapshot import RepositorySnapshotProvider

logger = logging.getLogger(__name__)


class SourceProvider(Protocol):
    async def fetch(self, metadata: ScanMetadata) -> SourceBundle: ...


class ScanEngine(Protocol):
    async def analyze(self, metadata: ScanMetadata, source: SourceBundle) -> ScanResult: ...


class ScanPipeline:
    def __init__(self, source: SourceProvider, engine: ScanEngine):
        self.source = source
        self.engine = engine

    async def run(self, metadata: ScanMetadata) -> ScanResult:
        source = SourceBundle.model_validate(await self.source.fetch(metadata))
        if source.commit_sha != metadata.commit_sha:
            raise ValueError("Fetched source does not match the queued immutable commit")
        result = ScanResult.model_validate(await self.engine.analyze(metadata, source))
        if not result.coverage:
            result = result.model_copy(
                update={
                    "review_mode": ReviewMode.legacy_ai,
                    "coverage": [legacy_diff_coverage(metadata.commit_sha, source.files)],
                }
            )
        return result


class ScannerPipeline:
    def __init__(
        self,
        snapshot=None,
        scanners=None,
        source=None,
        engine=None,
        graph=None,
        authorize=authorize_repository,
    ):
        self.snapshot = snapshot or RepositorySnapshotProvider()
        settings = get_settings()
        self.scanners = scanners or (
            RemoteScannerSuite(str(settings.scanner_service_url))
            if settings.scanner_service_url
            else None
        )
        self.source = source or GitHubSourceProvider()
        self.engine = engine or ContextReviewEngine()
        self.graph = (
            graph
            if graph is not None
            else (
                RemoteGraph(str(settings.scanner_service_url))
                if scanners is None and settings.scanner_service_url
                else None
            )
        )
        self.authorize = authorize

    async def run(
        self,
        metadata: ScanMetadata,
        *,
        scanner_checkpoint: ScannerStageCheckpoint | None = None,
        checkpoint_writer: Callable[[ScannerStageCheckpoint], Awaitable[None]] | None = None,
        ai_checkpoint: AIStageCheckpoint | None = None,
        ai_checkpoint_writer: Callable[[AIStageCheckpoint], Awaitable[None]] | None = None,
        deadline: float | None = None,
    ) -> ScanResult:
        settings = get_settings()
        if scanner_checkpoint is not None:
            if scanner_checkpoint.commit_sha != metadata.commit_sha:
                raise AdapterError("source_incomplete")
            result = scanner_checkpoint.scanner_result
            snapshot_paths = frozenset(scanner_checkpoint.snapshot_paths)
            graph_result = scanner_checkpoint.graph_result
            logger.info("Scan stage resumed stage=mandatory_scanners checkpoint=scanner-v1")
        else:
            if self.scanners is None:
                raise AdapterError("scanner_unavailable")
            shared_root = "/scan-data" if settings.scanner_service_url else None
            with TemporaryDirectory(prefix="aegis-scan-", dir=shared_root) as directory:
                root = Path(directory) / "source"
                root.mkdir()
                snapshot = await self.snapshot.fetch_into(metadata, root)
                logger.info("Scan stage completed stage=github_snapshot")
                graph_task = (
                    asyncio.create_task(self.graph.rank(snapshot, metadata)) if self.graph else None
                )
                try:
                    result = ScanResult.model_validate(await self.scanners.scan(snapshot))
                    logger.info("Scan stage completed stage=mandatory_scanners")
                except BaseException:
                    if graph_task:
                        graph_task.cancel()
                    raise
                graph_result = None
                if graph_task:
                    try:
                        graph_result = await asyncio.wait_for(graph_task, timeout=5)
                    except (Exception, asyncio.CancelledError):
                        # Context hints are optional; they never determine whether
                        # the scanner findings are complete.
                        graph_result = None
                snapshot_paths = snapshot.paths
            checkpoint = ScannerStageCheckpoint(
                commit_sha=metadata.commit_sha,
                scanner_result=result,
                snapshot_paths=sorted(snapshot_paths),
                graph_result=graph_result,
            )
            if checkpoint_writer is not None:
                await checkpoint_writer(checkpoint)
                logger.info("Scan checkpoint persisted stage=mandatory_scanners")
        findings = list(result.findings)
        engine_version = result.engine_version
        review_mode = ReviewMode.scanner_only
        coverage = [
            scanner_coverage(
                metadata.commit_sha,
                snapshot_paths,
                reported_findings=len(result.findings),
                omitted_findings=result.findings_omitted,
                image_scans_total=result.image_scans_total,
                image_scans_omitted=result.image_scans_omitted,
            )
        ]
        if settings.ai_scanning_enabled:
            repo = await asyncio.to_thread(self.authorize, metadata)
            logger.info("Scan stage completed stage=ai_authorization")
            if repo.get("ai_scan_enabled") is True:
                source = await self.source.fetch(metadata)
                logger.info("Scan stage completed stage=github_ai_source")
                if source.commit_sha != metadata.commit_sha:
                    raise ValueError("Fetched AI source does not match the queued commit")
                ai_result = await self.engine.analyze(
                    metadata,
                    source,
                    findings,
                    graph_result=graph_result,
                    ai_checkpoint=ai_checkpoint,
                    checkpoint_writer=ai_checkpoint_writer,
                    deadline=deadline,
                )
                logger.info("Scan stage completed stage=ai_review")
                seen = {(f.rule_id, f.file_path, f.line) for f in findings}
                findings.extend(
                    f for f in ai_result.findings if (f.rule_id, f.file_path, f.line) not in seen
                )
                engine_version = (engine_version + "+" + ai_result.engine_version)[:100]
                review_mode = ReviewMode.automated
                if not ai_result.coverage:
                    raise AdapterError("source_incomplete")
                coverage.extend(ai_result.coverage)
        return ScanResult(
            findings=findings,
            engine_version=engine_version,
            review_mode=review_mode,
            coverage=coverage,
            context_graph=graph_result,
            findings_omitted=result.findings_omitted,
            image_scans_total=result.image_scans_total,
            image_scans_omitted=result.image_scans_omitted,
        )
