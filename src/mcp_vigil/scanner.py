"""Connect to MCP servers and record everything they expose to the model."""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any, TypeVar

import anyio
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

from .models import Inventory, PromptInfo, ResourceInfo, ServerSpec, ToolInfo

MAX_PAGES = 50
T = TypeVar("T")


async def _paged(fetch: Callable[[str | None], Awaitable[Any]], attr: str) -> list[Any]:
    items: list[Any] = []
    cursor: str | None = None
    for _ in range(MAX_PAGES):
        page = await fetch(cursor)
        items.extend(getattr(page, attr) or [])
        cursor = page.next_cursor
        if not cursor:
            break
    return items


@asynccontextmanager
async def _http_with_headers(url: str, headers: dict[str, str]):
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client

    async with (
        create_mcp_http_client(headers=headers) as http,
        streamable_http_client(url, http_client=http) as streams,
    ):
        yield streams


def _connection_target(spec: ServerSpec) -> Any:
    if spec.url:
        # Remote servers usually need their auth header; without it every scan would fail with 401.
        return _http_with_headers(spec.url, dict(spec.headers)) if spec.headers else spec.url
    params = StdioServerParameters(
        command=spec.command or "",
        args=list(spec.args),
        env=dict(spec.env) or None,
        cwd=os.path.expanduser(spec.cwd) if spec.cwd else None,
    )
    # Server stderr would interleave with our report; drop it.
    return stdio_client(params, errlog=open(os.devnull, "w"))


async def inspect_server(spec: ServerSpec, timeout: float = 20.0, target: Any = None) -> Inventory:
    """Start (or reach) one server and list its tools, prompts and resources.

    ``target`` overrides how we connect; tests pass an in-process server object.
    """
    inv = Inventory(spec=spec)
    try:
        with anyio.fail_after(timeout):
            async with Client(target if target is not None else _connection_target(spec)) as client:
                info = client.server_info
                if info is not None:
                    inv.server_name, inv.server_version = info.name, info.version
                inv.instructions = client.instructions or ""
                caps = client.server_capabilities
                if caps.tools is not None:
                    for t in await _paged(lambda c: client.list_tools(cursor=c), "tools"):
                        ann = t.annotations
                        inv.tools.append(
                            ToolInfo(
                                name=t.name,
                                title=t.title,
                                description=t.description or "",
                                input_schema=dict(t.input_schema or {}),
                                read_only=ann.read_only_hint if ann else None,
                                destructive=ann.destructive_hint if ann else None,
                                open_world=ann.open_world_hint if ann else None,
                            )
                        )
                if caps.prompts is not None:
                    for p in await _paged(lambda c: client.list_prompts(cursor=c), "prompts"):
                        args = [(a.name, a.description or "") for a in (p.arguments or [])]
                        inv.prompts.append(PromptInfo(p.name, p.description or "", args))
                if caps.resources is not None:
                    for r in await _paged(lambda c: client.list_resources(cursor=c), "resources"):
                        inv.resources.append(ResourceInfo(r.name, str(r.uri), r.description or ""))
    except TimeoutError:
        inv.error = f"timed out after {timeout:g}s"
    except FileNotFoundError as exc:
        inv.error = f"command not found: {exc.filename or spec.command}"
    except Exception as exc:  # any failure to reach a server is reported, not fatal
        leaf = _first_leaf(exc)
        if isinstance(leaf, FileNotFoundError):
            inv.error = f"command not found: {leaf.filename or spec.command}"
        else:
            inv.error = f"{type(leaf).__name__}: {leaf}".strip().rstrip(":")
    return inv


def _first_leaf(exc: BaseException) -> BaseException:
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return exc


async def inspect_all(specs: list[ServerSpec], timeout: float = 20.0, concurrency: int = 4) -> list[Inventory]:
    results: list[Inventory | None] = [None] * len(specs)
    limiter = anyio.Semaphore(concurrency)

    async def one(i: int, spec: ServerSpec) -> None:
        async with limiter:
            results[i] = await inspect_server(spec, timeout)

    async with anyio.create_task_group() as tg:
        for i, spec in enumerate(specs):
            tg.start_soon(one, i, spec)
    return [r for r in results if r is not None]
