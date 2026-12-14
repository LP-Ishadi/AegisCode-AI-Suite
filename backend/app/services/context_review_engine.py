"""Bounded provider-independent review of immutable PR evidence."""

import asyncio
import json
import logging
from copy import deepcopy
from typing import Literal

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
    require_context_for_clean,
    require_file_read,
)

MAX_MODEL_STEPS = 5
MAX_CONVERSATION_CHARS = 180_000
GROQ_FILE_CHARS = 6_000
GROQ_MAX_RATE_WAIT = 30.0
GROQ_SCANNER_SAMPLE_LIMIT = 8
GROQ_SCANNER_MESSAGE_CHARS = 240
GROQ_LOCAL_FINDING_LIMIT = 8
GROQ_TOOL_MAX_TOKENS = 512
GROQ_FINAL_MAX_TOKENS = 2_000
logger = logging.getLogger(__name__)
GROQ_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List repository paths at the pinned commit.",
            "parameters": {
                "type": "object", "properties": {}, "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_special_files",
            "description": "List manifests, Dockerfiles, and CI files at the pinned commit.",
            "parameters": {
                "type": "object", "properties": {}, "additionalProperties": False,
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
    for attempt in range(2):
        try:
            return await call()
        except APIConnectionError:
            logger.warning("Groq connection failed phase=%s", phase)
            raise
        except APIStatusError as exc:
            delay = retry_after_seconds(exc) if exc.status_code == 429 else None
            if attempt or delay is None:
                logger.warning(
                    "Groq request rejected phase=%s status=%s", phase, exc.status_code
                )
                raise
            await asyncio.sleep(delay)
    raise AdapterError("upstream_unavailable", retryable=True)


class ContextReviewEngine:
    def __init__(self, settings: Settings | None = None, *, client_factory=AsyncOpenAI):
        self.settings = settings or get_settings()
        self.client_factory = client_factory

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
        pending = list(request["coverage_pending"])
        evidence_scope = request["evidence_scope"]
        coverage_context = request.get("coverage_context")
        instructions = system.replace(
            "Output one JSON object only.",
            "Use only the registered repository tools; never invent or execute a tool.",
        )
        last_result = None
        file_read_completed = False

        for step in range(MAX_MODEL_STEPS):
            tool_request = request if step == 0 else prompt(
                metadata,
                source.diff,
                step=step,
                tool_result=last_result,
                coverage_pending=pending,
                file_read_completed=file_read_completed,
                evidence_scope=evidence_scope,
                coverage_context=coverage_context,
            )
            tool_request = compact_groq_request(tool_request)
            tool_request.pop("system", None)

            async def request_tool():
                return await client.chat.completions.create(
                    model=provider.model,
                    messages=[
                        {"role": "system", "content": instructions},
                        {"role": "user", "content": json.dumps(tool_request)},
                    ],
                    tools=GROQ_TOOLS,
                    tool_choice="required",
                    reasoning_effort="low",
                    extra_body={"include_reasoning": False},
                    max_tokens=GROQ_TOOL_MAX_TOKENS,
                )

            response = await groq_call(request_tool, "native_tool")
            if len(response.choices) != 1:
                raise AdapterError("invalid_ai_output")
            choice = response.choices[0]
            calls = choice.message.tool_calls or []
            if choice.finish_reason != "tool_calls" or len(calls) != 1:
                raise AdapterError("invalid_ai_output")
            native = calls[0].function
            arguments = json.loads(native.arguments or "{}")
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
            if file_read_completed and not pending:
                break
        else:
            raise AdapterError("invalid_ai_output")

        final_request = prompt(
            metadata,
            source.diff,
            step=MAX_MODEL_STEPS,
            tool_result=last_result,
            coverage_pending=pending,
            file_read_completed=file_read_completed,
            evidence_scope=evidence_scope,
            coverage_context=coverage_context,
        )
        final_request = compact_groq_request(final_request)
        final_request.pop("system", None)
        final_request["next_required_action"] = (
            "Return the final security review as JSON matching the required schema."
        )
        schema = strict_json_schema(GroqFinalReply.model_json_schema())

        async def request_final():
            return await client.chat.completions.create(
                model=provider.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": json.dumps(final_request)},
                ],
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": "aegis_final_review",
                        "strict": True,
                        "schema": schema,
                    },
                },
                reasoning_effort="low",
                extra_body={"include_reasoning": False},
                max_tokens=GROQ_FINAL_MAX_TOKENS,
            )

        response = await groq_call(request_final, "final_schema")
        if (len(response.choices) != 1
            or response.choices[0].finish_reason != "stop"
            or not response.choices[0].message.content):
            raise AdapterError("invalid_ai_output")
        reply = GroqFinalReply.model_validate_json(response.choices[0].message.content)
        require_file_read(file_read_completed)
        require_context_for_clean(reply.findings, pending)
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
                            require_context_for_clean(reply.findings, pending)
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
        raise AdapterError("invalid_ai_output")
