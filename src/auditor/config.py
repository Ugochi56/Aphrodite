"""Configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv


@dataclass(frozen=True)
class Settings:
    sentry_dsn: str
    sentry_environment: str
    sentry_traces_sample_rate: float
    sentry_send_default_pii: bool
    llm_base_url: str
    llm_api_key: str
    llm_model: str
    agent_max_steps: int
    agent_temperature: float

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        return cls(
            sentry_dsn=os.getenv("SENTRY_DSN", "").strip(),
            sentry_environment=os.getenv("SENTRY_ENVIRONMENT", "dev").strip(),
            sentry_traces_sample_rate=float(os.getenv("SENTRY_TRACES_SAMPLE_RATE", "1.0")),
            sentry_send_default_pii=os.getenv("SENTRY_SEND_DEFAULT_PII", "true").lower()
            in {"1", "true", "yes"},
            llm_base_url=os.getenv("LLM_BASE_URL", "https://api.groq.com/openai/v1").strip(),
            llm_api_key=os.getenv("LLM_API_KEY", "").strip(),
            llm_model=os.getenv("LLM_MODEL", "llama-3.3-70b-versatile").strip(),
            agent_max_steps=int(os.getenv("AGENT_MAX_STEPS", "15")),
            agent_temperature=float(os.getenv("AGENT_TEMPERATURE", "0.1")),
        )
