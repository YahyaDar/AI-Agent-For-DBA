from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from typing import Annotated, Any

from fastapi import Depends, Request

from pgagent.api.healer_runner import HealerRunner
from pgagent.config import Settings, settings
from pgagent.copilot.client import LLMClient, OpenRouterClient
from pgagent.tools.db import ro_conn, store_conn

ConnOpener = Callable[[], AbstractContextManager[Any]]


def get_settings() -> Settings:
    return settings


def get_ro_opener() -> ConnOpener:
    return ro_conn


def get_store_opener() -> ConnOpener:
    return store_conn


def get_ro_conn(open_ro: Annotated[ConnOpener, Depends(get_ro_opener)]) -> Iterator[Any]:
    with open_ro() as conn:
        yield conn


def get_store_conn(open_store: Annotated[ConnOpener, Depends(get_store_opener)]) -> Iterator[Any]:
    with open_store() as conn:
        yield conn


def get_llm_client() -> LLMClient:
    return OpenRouterClient()


def get_healer_runner(request: Request) -> HealerRunner:
    return request.app.state.healer_runner
