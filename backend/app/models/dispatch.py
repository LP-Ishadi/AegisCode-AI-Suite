"""Validated GitHub metadata and worker contracts; source content is never queued."""

import json
from datetime import datetime
from pathlib import PurePosixPath
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, Field, field_validator, model_validator

from app.models.schemas import Finding, ReviewCoverage, ReviewMode, StrictModel

Sha = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
RepoName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", max_length=255)]


class RepositoryRef(BaseModel):
    id: int = Field(gt=0)
    full_name: RepoName

    @field_validator("full_name")
    @classmethod
    def safe_segments(cls, value: str) -> str:
        if any(part in {".", ".."} for part in value.split("/")):
            raise ValueError("Invalid repository name")
        return value


class Revision(BaseModel):
    sha: Sha
    ref: str = Field(min_length=1, max_length=255)
    repo: RepositoryRef | None = None


class Actor(BaseModel):
    login: str = Field(min_length=1, max_length=100)


class Installation(BaseModel):
    id: int = Field(gt=0)


class PRDetails(BaseModel):
    number: int = Field(gt=0)
    title: str = Field(min_length=1, max_length=1000)
    user: Actor
    head: Revision
    base: Revision
    merged: bool = False
    draft: bool = False
    merge_commit_sha: Sha | None = None
    updated_at: AwareDatetime


class PRDispatchEvent(BaseModel):
    action: str
    repository: RepositoryRef
    installation: Installation
    pull_request: PRDetails

    @model_validator(mode="after")
    def check_repositories(self):
        base = self.pull_request.base.repo
        if base is not None and base.id != self.repository.id:
            raise ValueError("Base repository must match webhook repository")
        if self.pull_request.merged:
            if self.pull_request.merge_commit_sha is None:
                raise ValueError("Merged PR requires merge commit SHA")
        return self


class ScanMetadata(StrictModel):
    github_repository_id: int = Field(gt=0)
    installation_id: int = Field(gt=0)
    repository_full_name: RepoName
    head_repository_id: int | None = Field(gt=0)
    head_repository_full_name: RepoName | None
    pull_request_number: int = Field(gt=0)
    title: str = Field(min_length=1, max_length=1000)
    author: str = Field(min_length=1, max_length=100)
    action: str
    merged: bool
    draft: bool
    base_sha: Sha
    head_sha: Sha
    commit_sha: Sha
    merge_commit_sha: Sha | None
    base_ref: str
    head_ref: str
    event_updated_at: datetime
    clone_url: str
    head_clone_url: str | None
    patch_url: str
    diff_url: str
    compare_url: str

    @classmethod
    def from_event(cls, event: PRDispatchEvent) -> "ScanMetadata":
        pr = event.pull_request
        name = event.repository.full_name
        head_name = pr.head.repo.full_name if pr.head.repo else None
        commit = pr.merge_commit_sha if pr.merged else pr.head.sha
        # Derive canonical GitHub URLs; never trust arbitrary webhook URL fields.
        return cls(
            github_repository_id=event.repository.id,
            installation_id=event.installation.id,
            head_repository_id=pr.head.repo.id if pr.head.repo else None,
            repository_full_name=name,
            head_repository_full_name=head_name,
            pull_request_number=pr.number,
            title=pr.title,
            author=pr.user.login,
            action=event.action,
            merged=pr.merged,
            draft=pr.draft,
            base_sha=pr.base.sha,
            head_sha=pr.head.sha,
            commit_sha=commit,
            merge_commit_sha=pr.merge_commit_sha,
            base_ref=pr.base.ref,
            head_ref=pr.head.ref,
            event_updated_at=pr.updated_at,
            clone_url=f"https://github.com/{name}.git",
            head_clone_url=f"https://github.com/{head_name}.git" if head_name else None,
            patch_url=f"https://github.com/{name}/pull/{pr.number}.patch",
            diff_url=f"https://github.com/{name}/pull/{pr.number}.diff",
            compare_url=f"https://api.github.com/repos/{name}/compare/{pr.base.sha}...{commit}",
        )


class ScanJob(StrictModel):
    id: UUID
    scan_id: UUID
    lease_token: UUID
    payload: ScanMetadata


class SourceBundle(StrictModel):
    """Bounded, in-memory source prepared/redacted by a trusted acquisition adapter."""

    commit_sha: Sha
    diff: str = Field(min_length=1, max_length=200_000)
    files: list[str] = Field(default_factory=list, max_length=1000)
    line_ranges: dict[str, list[tuple[int, int]]] = Field(default_factory=dict)
    local_findings: list[Finding] = Field(default_factory=list, max_length=1000)


class ScanResult(StrictModel):
    findings: list[Finding] = Field(max_length=1000)
    findings_omitted: int = Field(default=0, ge=0)
    image_scans_total: int = Field(default=0, ge=0, le=8)
    image_scans_omitted: int = Field(default=0, ge=0, le=8)
    engine_version: str = Field(min_length=1, max_length=100)
    review_mode: ReviewMode = ReviewMode.scanner_only
    coverage: list[ReviewCoverage] = Field(default_factory=list, max_length=2)
    context_graph: dict | None = None

    @model_validator(mode="after")
    def valid_image_scan_counts(self):
        if self.image_scans_omitted > self.image_scans_total:
            raise ValueError("Omitted image scans cannot exceed total image scans")
        return self


class ScannerStageCheckpoint(StrictModel):
    """Content-free resume state after immutable mandatory scanners complete."""

    version: Literal["scanner-v1"] = "scanner-v1"
    commit_sha: Sha
    scanner_result: ScanResult
    snapshot_paths: list[str] = Field(max_length=2000)
    graph_result: dict | None = None

    @model_validator(mode="after")
    def valid_checkpoint(self):
        result = self.scanner_result
        if result.review_mode is not ReviewMode.scanner_only:
            raise ValueError("Checkpoint must contain a scanner-only result")
        if result.coverage or result.context_graph is not None or len(result.findings) > 500:
            raise ValueError("Checkpoint scanner result is not a bounded raw scanner result")
        if len(set(self.snapshot_paths)) != len(self.snapshot_paths):
            raise ValueError("Checkpoint snapshot paths must be unique")
        for value in self.snapshot_paths:
            path = PurePosixPath(value)
            if (
                not value
                or len(value) > 1024
                or path.is_absolute()
                or any(part in {"", ".", ".."} for part in value.split("/"))
                or "\\" in value
                or any(ord(character) < 32 for character in value)
            ):
                raise ValueError("Checkpoint contains an invalid snapshot path")
        if self.graph_result is not None:
            if self.graph_result.get("commit") != self.commit_sha:
                raise ValueError("Checkpoint graph commit does not match")
            if len(json.dumps(self.graph_result, ensure_ascii=True)) > 32_768:
                raise ValueError("Checkpoint graph exceeds its bounded size")
        if len(self.model_dump_json()) > 5_242_880:
            raise ValueError("Checkpoint exceeds its bounded size")
        return self


class AIResumeToolCall(StrictModel):
    name: Literal["list_files", "list_special_files", "read_file"]
    path: str | None = Field(default=None, min_length=1, max_length=1024)
    start_line: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def valid_arguments(self):
        if self.name == "read_file":
            if self.path is None or self.path.startswith("/") or "\\" in self.path:
                raise ValueError("Checkpoint contains an unsafe tool path")
            if any(part in {"", ".", ".."} for part in self.path.split("/")):
                raise ValueError("Checkpoint contains an unsafe tool path")
        elif self.path is not None or self.start_line is not None:
            raise ValueError("List tools do not take arguments")
        return self


class AIStageCheckpoint(StrictModel):
    """Bounded Groq progress; full repository source is never persisted."""

    version: Literal["groq-ai-v1"] = "groq-ai-v1"
    commit_sha: Sha
    model: str = Field(min_length=1, max_length=100)
    request_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    next_step: int = Field(ge=0, le=8)
    next_batch_index: int = Field(ge=0, le=4)
    tool_phase_complete: bool = False
    coverage_pending: list[str] = Field(default_factory=list, max_length=1000)
    read_file_paths: list[str] = Field(default_factory=list, max_length=1000)
    read_file_ranges: dict[str, list[tuple[int, int]]] = Field(default_factory=dict)
    file_read_completed: bool = False
    batch_candidates: list[Finding] = Field(default_factory=list, max_length=100)
    last_tool: AIResumeToolCall | None = None
    final_findings: list[Finding] | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def valid_progress(self):
        paths = [*self.coverage_pending, *self.read_file_paths, *self.read_file_ranges]
        if len(set(paths)) > 2000:
            raise ValueError("Checkpoint contains too many paths")
        for path in paths:
            if (
                not path
                or len(path) > 1024
                or path.startswith("/")
                or "\\" in path
                or any(part in {"", ".", ".."} for part in path.split("/"))
            ):
                raise ValueError("Checkpoint contains an unsafe path")
        if sum(len(ranges) for ranges in self.read_file_ranges.values()) > 2000:
            raise ValueError("Checkpoint contains too many read ranges")
        if any(
            left < 1 or right < left
            for ranges in self.read_file_ranges.values()
            for left, right in ranges
        ):
            raise ValueError("Checkpoint contains an invalid read range")
        if self.tool_phase_complete and self.next_batch_index < 1:
            raise ValueError("Completed tool phase must include a processed batch")
        if len(self.model_dump_json()) > 524_288:
            raise ValueError("AI checkpoint exceeds its bounded size")
        return self
