"""Bounded provider-independent review of immutable PR evidence."""

import asyncio
import inspect
import json
import logging
import re
import time
from copy import deepcopy
from functools import lru_cache
from typing import Literal

import tiktoken
from openai import APIConnectionError, APIStatusError, AsyncOpenAI
from pydantic import Field, ValidationError

from app.core.config import Settings, get_settings
from app.models.dispatch import ScanMetadata, ScanResult, SourceBundle
from app.models.schemas import Finding, ReviewMode, StrictModel
from app.services.adapter_errors import AdapterError
from app.services.ai_providers import selected_provider
from app.services.coverage_ledger import ai_coverage
from app.services.manual_review import (
    AIProposal,
    ModelReply,
    RepositoryTools,
    ToolCall,
    checked_findings,
    prepared_prompt,
    prompt,
    record_file_read,
    require_context_for_final,
    require_file_read,
)

MAX_MODEL_STEPS = 5
MAX_GROQ_MODEL_STEPS = 8
MAX_CONVERSATION_CHARS = 180_000
GROQ_FILE_CHARS = 6_000
GROQ_MAX_RATE_WAIT = 30.0
GROQ_NETWORK_ATTEMPTS = 3
GROQ_RETRY_BASE_SECONDS = 0.5
GROQ_SCANNER_SAMPLE_LIMIT = 8
GROQ_SCANNER_MESSAGE_CHARS = 240
GROQ_LOCAL_FINDING_LIMIT = 8
GROQ_TOOL_MAX_TOKENS = 512
GROQ_FINAL_MAX_TOKENS = 2_000
GROQ_REQUEST_TOKEN_BUDGET = 7_500
GROQ_DIFF_BATCH_TOKEN_BUDGET = 3_000
GROQ_MAX_DIFF_BATCHES = 4
GROQ_TPM_BUDGET = 8_000
GROQ_TPM_WINDOW_SECONDS = 60.0
GROQ_TOKEN_ENCODING = "o200k_harmony"
GROQ_MESSAGE_OVERHEAD_TOKENS = 32
GROQ_OMITTED_DIFF_MESSAGE = (
    "Omitted after all bounded diff batches were supplied to preserve the token budget. "
    "Use repository tools for any source needed now."
)
logger = logging.getLogger(__name__)
GROQ_BATCH_FINDINGS_PROPERTY = {
    "type": "array",
    "maxItems": 8,
    "description": (
        "Candidate security findings supported by the current diff batch. Include an "
        "empty array when the batch has no supported candidate. Each item must follow "
        "the final finding schema, including exact evidence."
    ),
    "items": {"type": "object"},
}
GROQ_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List repository paths at the pinned commit.",
            "parameters": {
                "type": "object",
                "properties": {"batch_findings": GROQ_BATCH_FINDINGS_PROPERTY},
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_special_files",
            "description": "List manifests, Dockerfiles, and CI files at the pinned commit.",
            "parameters": {
                "type": "object",
                "properties": {"batch_findings": GROQ_BATCH_FINDINGS_PROPERTY},
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a bounded file chunk at the pinned commit.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer", "minimum": 1},
                    "batch_findings": GROQ_BATCH_FINDINGS_PROPERTY,
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    },
]


class GroqFinalReply(StrictModel):
    kind: Literal["final"]
    findings: list[AIProposal] = Field(max_length=100)


class RollingTokenBudget:
    """Conservative sliding-window admission for one sequential provider worker."""

    def __init__(
        self,
        limit: int = GROQ_TPM_BUDGET,
        window_seconds: float = GROQ_TPM_WINDOW_SECONDS,
        *,
        clock=time.monotonic,
        sleeper=asyncio.sleep,
    ):
        self.limit = limit
        self.window_seconds = window_seconds
        self.clock = clock
        self.sleeper = sleeper
        self.reservations: list[dict[str, float | int]] = []

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        self.reservations = [
            item for item in self.reservations if float(item["created_at"]) > cutoff
        ]

    async def reserve(self, tokens: int) -> dict[str, float | int]:
        if tokens <= 0 or tokens > self.limit:
            raise AdapterError("source_incomplete")
        while True:
            now = self.clock()
            self._prune(now)
            used = sum(int(item["tokens"]) for item in self.reservations)
            if used + tokens <= self.limit:
                reservation: dict[str, float | int] = {
                    "created_at": now,
                    "tokens": tokens,
                }
                self.reservations.append(reservation)
                return reservation
            delay = max(
                0.001,
                float(self.reservations[0]["created_at"]) + self.window_seconds - now,
            )
            logger.info("Groq local TPM window waiting seconds=%.3f", delay)
            await self.sleeper(delay)

    def reconcile(self, reservation: dict[str, float | int], actual_tokens: int) -> None:
        """Refund unused output capacity after Groq reports actual token usage."""
        if reservation not in self.reservations or actual_tokens <= 0:
            return
        reservation["tokens"] = min(int(reservation["tokens"]), actual_tokens)


def strict_json_schema(value):
    if isinstance(value, dict):
        result = {key: strict_json_schema(item) for key, item in value.items()}
        if "properties" in result:
            result["additionalProperties"] = False
            result["required"] = list(result["properties"])
        return result
    if isinstance(value, list):
        return [strict_json_schema(item) for item in value]
    return value


@lru_cache
def groq_token_encoding():
    """Load the tokenizer used by GPT-OSS once per worker process."""
    return tiktoken.get_encoding(GROQ_TOKEN_ENCODING)


def groq_request_token_count(
    messages: list[dict],
    *,
    tools: list[dict] | None = None,
    response_format: dict | None = None,
) -> int:
    """Count serialized Groq input, including registered tools or output schema."""
    payload: dict = {"messages": messages}
    if tools is not None:
        payload["tools"] = tools
    if response_format is not None:
        payload["response_format"] = response_format
    serialized = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
    # Repository text is untrusted and may contain strings that resemble model
    # control tokens. Count them as ordinary text; never interpret them locally.
    token_ids = groq_token_encoding().encode(serialized, disallowed_special=())
    return len(token_ids) + GROQ_MESSAGE_OVERHEAD_TOKENS


def groq_text_token_count(value: str) -> int:
    """Count untrusted diff text without interpreting tokenizer control strings."""
    return len(groq_token_encoding().encode(value, disallowed_special=()))


def groq_diff_units(diff: str) -> list[dict]:
    """Preserve file and hunk boundaries while preparing bounded diff batches."""
    try:
        patches = json.loads(diff)
    except (TypeError, ValueError):
        raise AdapterError("source_incomplete") from None
    if not isinstance(patches, list):
        raise AdapterError("source_incomplete")
    units = []
    for patch in patches:
        if (
            not isinstance(patch, dict)
            or not isinstance(patch.get("file"), str)
            or not isinstance(patch.get("patch"), str)
        ):
            raise AdapterError("source_incomplete")
        parts = [part for part in re.split(r"(?m)(?=^@@ )", patch["patch"]) if part]
        if not parts:
            raise AdapterError("source_incomplete")
        for index, part in enumerate(parts, start=1):
            units.append(
                {
                    "file": patch["file"],
                    "status": patch.get("status"),
                    "hunk": index,
                    "patch": part,
                }
            )
    return units


def groq_diff_batches(diff: str) -> list[str]:
    """Greedily pack complete hunks into tokenizer-measured JSON batches."""
    units = groq_diff_units(diff)
    if not units:
        return ["[]"]
    batches: list[str] = []
    current: list[dict] = []
    for unit in units:
        candidate = json.dumps([*current, unit], ensure_ascii=True, separators=(",", ":"))
        if current and groq_text_token_count(candidate) > GROQ_DIFF_BATCH_TOKEN_BUDGET:
            batches.append(json.dumps(current, ensure_ascii=True, separators=(",", ":")))
            current = [unit]
        else:
            current.append(unit)
        single = json.dumps(current, ensure_ascii=True, separators=(",", ":"))
        if len(current) == 1 and groq_text_token_count(single) > GROQ_REQUEST_TOKEN_BUDGET:
            # Splitting inside a hunk can corrupt line-number meaning. Fail closed
            # instead and let a later configurable limit make that policy explicit.
            raise AdapterError("source_incomplete")
    if current:
        batches.append(json.dumps(current, ensure_ascii=True, separators=(",", ":")))
    if len(batches) > GROQ_MAX_DIFF_BATCHES:
        logger.warning(
            "Groq diff batching rejected batches=%s limit=%s",
            len(batches),
            GROQ_MAX_DIFF_BATCHES,
        )
        raise AdapterError("source_incomplete")
    return batches


def require_groq_token_budget(
    messages: list[dict],
    *,
    phase: str,
    reserved_output_tokens: int,
    tools: list[dict] | None = None,
    response_format: dict | None = None,
) -> int:
    """Fail closed before a request that cannot fit the bounded Groq budget."""
    input_tokens = groq_request_token_count(
        messages, tools=tools, response_format=response_format
    )
    if input_tokens + reserved_output_tokens > GROQ_REQUEST_TOKEN_BUDGET:
        logger.warning(
            "Groq token preflight rejected phase=%s input_tokens=%s "
            "reserved_output_tokens=%s budget=%s",
            phase,
            input_tokens,
            reserved_output_tokens,
            GROQ_REQUEST_TOKEN_BUDGET,
        )
        raise AdapterError("source_incomplete")
    return input_tokens


def compact_groq_request(request: dict) -> dict:
    """Remove duplicated file bodies without claiming they were supplied to the model."""
    compact = deepcopy(request)
    context = compact.get("auto_context") or {}
    included = context.get("included") or []
    scope = compact.get("evidence_scope") or {}
    coverage = compact.get("coverage_context") or {}
    pending = set(compact.get("coverage_pending") or [])
    omitted = list(coverage.get("omitted") or [])
    omitted_paths = {item.get("path") for item in omitted}
    for item in included:
        path = item.get("path")
        if not path:
            continue
        if item.get("kind") == "changed":
            pending.add(path)
        if path not in omitted_paths:
            omitted.append({"path": path, "reason": "provider_token_budget"})
            omitted_paths.add(path)
    scope["auto_context_paths"] = []
    coverage["omitted"] = omitted
    coverage["selection"] = "PR diff plus native repository tool reads"
    compact["auto_context"] = None
    compact["coverage_pending"] = sorted(pending)
    compact["evidence_scope"] = scope
    compact["coverage_context"] = coverage
    findings = list(compact.get("local_findings") or [])
    compact["local_findings"] = findings[:GROQ_LOCAL_FINDING_LIMIT]
    compact["local_findings_omitted"] = max(
        0, len(findings) - GROQ_LOCAL_FINDING_LIMIT
    )
    scanner = compact.get("scanner_evidence")
    if isinstance(scanner, dict):
        samples = list(scanner.get("sampled_findings") or [])
        by_source: dict[str, list[dict]] = {}
        for item in samples:
            by_source.setdefault(item.get("source", "other"), []).append(item)
        selected = []
        source_order = ("code", "dependency", "secret", "image", "other")
        while len(selected) < GROQ_SCANNER_SAMPLE_LIMIT:
            added = False
            for source in source_order:
                bucket = by_source.get(source) or []
                if bucket and len(selected) < GROQ_SCANNER_SAMPLE_LIMIT:
                    item = bucket.pop(0).copy()
                    item["message"] = str(item.get("message", ""))[
                        :GROQ_SCANNER_MESSAGE_CHARS
                    ]
                    selected.append(item)
                    added = True
            if not added:
                break
        scanner["sampled_findings"] = selected
        scanner["omitted_findings"] = int(scanner.get("omitted_findings") or 0) + (
            len(samples) - len(selected)
        )
    for key in (
        "output_schema",
        "response_examples",
        "response_examples_note",
        "example_next_reply",
        "schema_rule",
        "allowed_tools",
    ):
        compact.pop(key, None)
    return compact


def retry_after_seconds(exc: APIStatusError) -> float | None:
    value = exc.response.headers.get("retry-after")
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        return None
    return seconds if 0 <= seconds <= GROQ_MAX_RATE_WAIT else None


async def groq_call(call, phase: str):
    for attempt in range(GROQ_NETWORK_ATTEMPTS):
        try:
            return await call()
        except APIConnectionError:
            if attempt + 1 >= GROQ_NETWORK_ATTEMPTS:
                logger.warning("Groq connection retries exhausted phase=%s", phase)
                raise
            delay = GROQ_RETRY_BASE_SECONDS * (2**attempt)
            logger.info(
                "Groq connection retrying phase=%s attempt=%s delay=%.2f",
                phase,
                attempt + 2,
                delay,
            )
            await asyncio.sleep(delay)
        except APIStatusError as exc:
            retryable = exc.status_code == 429 or exc.status_code >= 500
            if not retryable or attempt + 1 >= GROQ_NETWORK_ATTEMPTS:
                logger.warning(
                    "Groq request rejected phase=%s status=%s", phase, exc.status_code
                )
                raise
            delay = retry_after_seconds(exc)
            if delay is None:
                delay = GROQ_RETRY_BASE_SECONDS * (2**attempt)
            logger.info(
                "Groq request retrying phase=%s attempt=%s status=%s delay=%.2f",
                phase,
                attempt + 2,
                exc.status_code,
                delay,
            )
            await asyncio.sleep(delay)
    raise AdapterError("upstream_unavailable", retryable=True)


class ContextReviewEngine:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client_factory=AsyncOpenAI,
        groq_token_budget: RollingTokenBudget | None = None,
    ):
        self.settings = settings or get_settings()
        self.client_factory = client_factory
        # ScannerPipeline keeps one engine for its sequential worker loop, so
        # this rolling window also covers consecutive scans in that process.
        self.groq_token_budget = groq_token_budget or RollingTokenBudget()

    async def _groq_limited_call(
        self,
        call,
        *,
        phase: str,
        input_tokens: int,
        reserved_output_tokens: int,
    ):
        async def admitted_call():
            reservation = await self.groq_token_budget.reserve(
                input_tokens + reserved_output_tokens
            )
            response = await call()
            usage = getattr(response, "usage", None)
            prompt_tokens = getattr(usage, "prompt_tokens", None)
            completion_tokens = getattr(usage, "completion_tokens", None)
            if isinstance(prompt_tokens, int) and isinstance(completion_tokens, int):
                self.groq_token_budget.reconcile(
                    reservation, prompt_tokens + completion_tokens
                )
            return response

        return await groq_call(admitted_call, phase)

    async def _analyze_groq(
        self,
        client,
        provider,
        metadata: ScanMetadata,
        source: SourceBundle,
        tools: RepositoryTools,
        request: dict,
    ) -> ScanResult:
        request = compact_groq_request(request)
        system = request.pop("system")
        diff_batches = groq_diff_batches(request["pr_diff"])
        pending = list(request["coverage_pending"])
        evidence_scope = request["evidence_scope"]
        coverage_context = request.get("coverage_context")
        instructions = system.replace(
            "Output one JSON object only.",
            "Use only the registered repository tools; never invent or execute a tool. "
            "For each diff batch, put up to eight supported candidate findings in the "
            "tool call's batch_findings array. Use the same fields and evidence format "
            "required for final findings; otherwise use an empty array.",
        )
        last_result = None
        file_read_completed = False
        batch_candidates: list[AIProposal] = []
        batch_index = 0

        for step in range(MAX_GROQ_MODEL_STEPS):
            tool_request = request if step == 0 else prompt(
                metadata,
                "",
                step=step,
                tool_result=last_result,
                coverage_pending=pending,
                file_read_completed=file_read_completed,
                evidence_scope=evidence_scope,
                coverage_context=coverage_context,
            )
            tool_request = compact_groq_request(tool_request)
            tool_request.pop("system", None)
            if batch_index < len(diff_batches):
                tool_request["pr_diff"] = diff_batches[batch_index]
                tool_request["diff_batch"] = {
                    "number": batch_index + 1,
                    "total": len(diff_batches),
                    "instruction": (
                        "Review this complete file/hunk batch. Include supported candidate "
                        "findings in the selected tool's batch_findings argument."
                    ),
                }
            else:
                tool_request["pr_diff"] = GROQ_OMITTED_DIFF_MESSAGE
            tool_messages = [
                {"role": "system", "content": instructions},
                {"role": "user", "content": json.dumps(tool_request)},
            ]
            input_tokens = require_groq_token_budget(
                tool_messages,
                phase="native_tool",
                reserved_output_tokens=GROQ_TOOL_MAX_TOKENS,
                tools=GROQ_TOOLS,
            )

            async def request_tool():
                return await client.chat.completions.create(
                    model=provider.model,
                    messages=tool_messages,
                    tools=GROQ_TOOLS,
                    tool_choice="required",
                    reasoning_effort="low",
                    extra_body={"include_reasoning": False},
                    max_tokens=GROQ_TOOL_MAX_TOKENS,
                )

            response = await self._groq_limited_call(
                request_tool,
                phase="native_tool",
                input_tokens=input_tokens,
                reserved_output_tokens=GROQ_TOOL_MAX_TOKENS,
            )
            if len(response.choices) != 1:
                raise AdapterError("invalid_ai_output")
            choice = response.choices[0]
            calls = choice.message.tool_calls or []
            if choice.finish_reason != "tool_calls" or len(calls) != 1:
                raise AdapterError("invalid_ai_output")
            native = calls[0].function
            arguments = json.loads(native.arguments or "{}")
            raw_candidates = arguments.pop("batch_findings", [])
            if not isinstance(raw_candidates, list) or len(raw_candidates) > 8:
                raise AdapterError("invalid_ai_output")
            try:
                candidates = [AIProposal.model_validate(item) for item in raw_candidates]
            except ValidationError:
                raise AdapterError("invalid_ai_output") from None
            known_candidates = {
                (item.rule_id, item.file_path, item.line) for item in batch_candidates
            }
            for candidate in candidates:
                key = (candidate.rule_id, candidate.file_path, candidate.line)
                if key not in known_candidates:
                    batch_candidates.append(candidate)
                    known_candidates.add(key)
            if len(batch_candidates) > 100:
                raise AdapterError("source_incomplete")
            reply = ToolCall.model_validate({"name": native.name, **arguments})
            try:
                last_result = await tools.execute(reply)
            except ValueError:
                last_result = {"error": "unsupported_file_or_tree", "path": reply.path}
            if reply.name == "read_file" and "content" in last_result:
                file_read_completed = (
                    record_file_read(evidence_scope, pending, last_result)
                    or file_read_completed
                )
            if batch_index < len(diff_batches):
                batch_index += 1
            if batch_index == len(diff_batches) and file_read_completed and not pending:
                break
        else:
            raise AdapterError("invalid_ai_output")

        final_request = prompt(
            metadata,
            "",
            step=MAX_MODEL_STEPS,
            tool_result=last_result,
            coverage_pending=pending,
            file_read_completed=file_read_completed,
            evidence_scope=evidence_scope,
            coverage_context=coverage_context,
        )
        final_request = compact_groq_request(final_request)
        final_request.pop("system", None)
        final_request["pr_diff"] = GROQ_OMITTED_DIFF_MESSAGE
        final_request["next_required_action"] = (
            "Return the final security review as JSON matching the required schema."
        )
        final_request["batch_candidates"] = [
            item.model_dump(mode="json") for item in batch_candidates
        ]
        schema = strict_json_schema(GroqFinalReply.model_json_schema())
        response_format = {
            "type": "json_schema",
            "json_schema": {
                "name": "aegis_final_review",
                "strict": True,
                "schema": schema,
            },
        }
        final_messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps(final_request)},
        ]
        input_tokens = require_groq_token_budget(
            final_messages,
            phase="final_schema",
            reserved_output_tokens=GROQ_FINAL_MAX_TOKENS,
            response_format=response_format,
        )

        async def request_final():
            return await client.chat.completions.create(
                model=provider.model,
                messages=final_messages,
                response_format=response_format,
                reasoning_effort="low",
                extra_body={"include_reasoning": False},
                max_tokens=GROQ_FINAL_MAX_TOKENS,
            )

        response = await self._groq_limited_call(
            request_final,
            phase="final_schema",
            input_tokens=input_tokens,
            reserved_output_tokens=GROQ_FINAL_MAX_TOKENS,
        )
        if (len(response.choices) != 1
            or response.choices[0].finish_reason != "stop"
            or not response.choices[0].message.content):
            raise AdapterError("invalid_ai_output")
        reply = GroqFinalReply.model_validate_json(response.choices[0].message.content)
        require_file_read(file_read_completed)
        require_context_for_final(pending)
        findings = await checked_findings(
            metadata,
            reply.findings,
            tools,
            mode=ReviewMode.automated,
            evidence_scope=evidence_scope,
        )
        return ScanResult(
            findings=findings,
            engine_version=f"{provider.name}-context/{provider.model}"[:100],
            review_mode=ReviewMode.automated,
            coverage=[ai_coverage(
                metadata.commit_sha,
                ReviewMode.automated,
                evidence_scope,
                coverage_context,
                pending,
            )],
        )

    async def analyze(
        self,
        metadata: ScanMetadata,
        source: SourceBundle,
        scanner_findings: list[Finding],
        graph_result: dict | None = None,
    ) -> ScanResult:
        if not self.settings.ai_scanning_enabled:
            raise AdapterError("ai_configuration")
        provider = selected_provider(self.settings)
        if source.commit_sha != metadata.commit_sha:
            raise AdapterError("source_incomplete")
        tools = RepositoryTools(
            metadata,
            max_file_chars=GROQ_FILE_CHARS if provider.name == "groq" else 16_000,
        )
        await tools.ready()
        request = await prepared_prompt(
            metadata, source, tools, scanner_findings, graph_result=graph_result
        )
        instructions = request["system"]
        messages = [{"role": "user", "content": json.dumps(request)}]
        pending = list(request["coverage_pending"])
        file_read_completed = False
        evidence_scope = request["evidence_scope"]
        coverage_context = request.get("coverage_context")

        try:
            client_options = {"api_key": provider.api_key, "timeout": 35, "max_retries": 0}
            if provider.base_url:
                client_options["base_url"] = provider.base_url
            async with self.client_factory(**client_options) as client:
                if provider.name == "groq":
                    return await self._analyze_groq(
                        client, provider, metadata, source, tools, request
                    )
                for step in range(MAX_MODEL_STEPS):
                    if len(json.dumps(messages)) > MAX_CONVERSATION_CHARS:
                        raise AdapterError("source_incomplete")
                    if provider.chat_completions:
                        response = await client.chat.completions.create(
                            model=provider.model,
                            messages=[{"role": "system", "content": instructions}, *messages],
                            response_format={"type": "json_object"},
                            max_tokens=4000,
                        )
                        if (len(response.choices) != 1
                            or response.choices[0].finish_reason != "stop"
                            or not response.choices[0].message.content):
                            raise AdapterError("invalid_ai_output")
                        reply = ModelReply.model_validate_json(
                            response.choices[0].message.content
                        )
                    else:
                        response = await client.responses.parse(
                            model=provider.model,
                            instructions=instructions,
                            input=messages,
                            text_format=ModelReply,
                            max_output_tokens=4000,
                            store=False,
                        )
                        if response.status != "completed" or response.output_parsed is None:
                            raise AdapterError("invalid_ai_output")
                        reply = ModelReply.model_validate(response.output_parsed)
                    if reply.kind == "final":
                        try:
                            require_file_read(file_read_completed)
                            require_context_for_final(pending)
                            findings = await checked_findings(
                                metadata,
                                reply.findings,
                                tools,
                                mode=ReviewMode.automated,
                                evidence_scope=evidence_scope,
                            )
                        except ValueError as exc:
                            messages.extend(
                                [
                                    {"role": "assistant", "content": reply.model_dump_json()},
                                    {"role": "user", "content": str(exc)},
                                ]
                            )
                            continue
                        return ScanResult(
                            findings=findings,
                            engine_version=f"{provider.name}-context/{provider.model}"[:100],
                            review_mode=ReviewMode.automated,
                            coverage=[ai_coverage(
                                metadata.commit_sha, ReviewMode.automated,
                                evidence_scope, coverage_context, pending,
                            )],
                        )
                    try:
                        result = await tools.execute(reply.tool)
                    except ValueError:
                        # Unsupported files are not counted as reviewed evidence.
                        result = {"error": "unsupported_file_or_tree", "path": reply.tool.path}
                    if reply.tool.name == "read_file" and "content" in result:
                        file_read_completed = (
                            record_file_read(evidence_scope, pending, result)
                            or file_read_completed
                        )
                    next_request = prompt(
                        metadata,
                        "",
                        step=step + 1,
                        tool_result=result,
                        coverage_pending=pending,
                        file_read_completed=file_read_completed,
                        evidence_scope=evidence_scope,
                        coverage_context=coverage_context,
                    )
                    messages.extend(
                        [
                            {"role": "assistant", "content": reply.model_dump_json()},
                            {"role": "user", "content": json.dumps(next_request)},
                        ]
                    )
        except AdapterError:
            raise
        except APIConnectionError:
            raise AdapterError("upstream_unavailable", retryable=True) from None
        except APIStatusError as exc:
            raise AdapterError(
                "upstream_unavailable"
                if exc.status_code == 429 or exc.status_code >= 500
                else "ai_configuration",
                retryable=exc.status_code == 429 or exc.status_code >= 500,
            ) from None
        except (ValidationError, ValueError, TypeError, AttributeError, IndexError, KeyError):
            raise AdapterError("invalid_ai_output") from None
        finally:
            close = getattr(tools, "aclose", None)
            if close is not None:
                closing = close()
                if inspect.isawaitable(closing):
                    await closing
        raise AdapterError("invalid_ai_output")
