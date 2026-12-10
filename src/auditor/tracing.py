"""Sentry Agent Tracing initialization and GenAI span helpers (sentry-sdk v3)."""

from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any, Iterator

import sentry_sdk
from sentry_sdk.consts import OP
from sentry_sdk.integrations.openai import OpenAIIntegration

from auditor.config import Settings

AGENT_NAME = "Security Auditor Agent"


def init_sentry(settings: Settings, *, transport: Any | None = None) -> bool:
    """Initialize Sentry SDK v3 with Agent Tracing and OpenAI auto-instrumentation.

    Returns True when a DSN (or custom test transport) is configured.
    """
    if not settings.sentry_dsn and transport is None:
        return False

    init_kwargs: dict[str, Any] = {
        "dsn": settings.sentry_dsn or "https://examplePublicKey@o0.ingest.sentry.io/0",
        "environment": settings.sentry_environment,
        "traces_sample_rate": settings.sentry_traces_sample_rate,
        "data_collection": {
            "gen_ai": {
                "inputs": settings.sentry_send_default_pii,
                "outputs": settings.sentry_send_default_pii,
            }
        },
        "integrations": [
            OpenAIIntegration(),
        ],
    }
    if transport is not None:
        init_kwargs["transport"] = transport

    sentry_sdk.init(**init_kwargs)
    return True


def set_conversation_id(conversation_id: str) -> None:
    """Attach a Sentry AI Conversation ID to group multi-turn runs."""
    sentry_sdk.ai.set_conversation_id(conversation_id)
    sentry_sdk.set_tag("gen_ai.conversation.id", conversation_id)


@contextmanager
def trace_agent_invocation(
    *,
    model: str,
    conversation_id: str,
    target_path: str,
    agent_name: str = AGENT_NAME,
    turn_label: str = "audit",
) -> Iterator[Any]:
    """Start a fresh trace root + gen_ai.invoke_agent parent span."""
    sentry_sdk.new_trace()
    set_conversation_id(conversation_id)
    with sentry_sdk.start_span(
        name=f"security_auditor.{turn_label}",
        attributes={
            "sentry.op": "ai.pipeline",
            "auditor.target_path": target_path,
            "gen_ai.request.model": model,
            "gen_ai.conversation.id": conversation_id,
        },
    ):
        with sentry_sdk.start_span(
            name=f"invoke_agent {agent_name}",
            attributes={
                "sentry.op": OP.GEN_AI_INVOKE_AGENT,
                "gen_ai.operation.name": "invoke_agent",
                "gen_ai.agent.name": agent_name,
                "gen_ai.request.model": model,
                "gen_ai.conversation.id": conversation_id,
            },
        ) as agent_span:
            yield agent_span


@contextmanager
def trace_tool_execution(
    *,
    tool_name: str,
    tool_call_id: str,
    arguments: dict[str, Any],
) -> Iterator[Any]:
    """Wrap a single tool execution in a gen_ai.execute_tool span."""
    with sentry_sdk.start_span(
        name=f"execute_tool {tool_name}",
        attributes={
            "sentry.op": OP.GEN_AI_EXECUTE_TOOL,
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": tool_name,
            "gen_ai.tool.call.id": tool_call_id,
            "gen_ai.tool.call.arguments": json.dumps(arguments, default=str),
        },
    ) as tool_span:
        try:
            yield tool_span
        except Exception:
            tool_span.status = "error"
            raise


def current_trace_id() -> str | None:
    """Return the active Sentry trace ID if inside a span."""
    span = sentry_sdk.get_current_span()
    if span is not None:
        return getattr(span, "trace_id", None)
    return None


def flush_sentry(timeout: float = 5.0) -> None:
    """Flush pending Sentry events and spans before CLI exit."""
    sentry_sdk.flush(timeout=timeout)
