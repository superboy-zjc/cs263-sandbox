"""The web server of the demo: a chat page and the API behind it.

The server is meant for one presenter on one machine. It binds to the
loopback address by default, checks the ``Host`` and ``Origin`` of every
request, keeps model keys in memory only, and never runs model-written code
itself: code goes to the sandbox's MCP server through ``demo.mcp_client``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
import hmac
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles

from demo import scenarios
from demo.agent import Assistant
from demo.llm import ProviderError, open_session
from demo.mcp_client import McpSandbox, SandboxToolError, SandboxUnavailable
from demo.settings import (
    DEFAULT_ANTHROPIC_MODEL,
    EFFORT_LEVELS,
    LIBRARY_NAMES,
    LlmSettings,
    PolicySettings,
    SettingsError,
    policy_presets,
)
from demo.tools import Toolbox
from demo.workspace import (
    IMAGE_TYPES,
    MAX_UPLOAD_BYTES,
    TEXT_SUFFIXES,
    Workspace,
    WorkspaceError,
)
from sandbox.explain import RULES


STATIC_DIRECTORY = Path(__file__).resolve().parent / "static"
MAX_JSON_BYTES = 512 * 1024
TOKEN_COOKIE = "sandbox_demo_token"
REQUEST_HEADER = "x-sandbox-demo"
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "[::1]")
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


@dataclass(frozen=True)
class AppConfig:
    """How the server is started.

    Attributes:
        workspace: The directory that holds the working copy of the files.
        allowed_hosts: Host names (without port) the server answers to.
        token: If set, a browser must present it once (``/?token=...``).
        llm: The model settings at start.
    """

    workspace: Path
    allowed_hosts: tuple[str, ...] = LOOPBACK_HOSTS
    token: str = ""
    llm: LlmSettings = LlmSettings()


class _BadRequest(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def llm_from_environment() -> LlmSettings:
    """Reads optional start-up model settings from ``DEMO_LLM_*`` variables.

    ``DEMO_LLM_API_KEY`` is the key for exactly this provider and address,
    for example a compatible server such as DeepSeek. Without it the provider
    SDKs find ``ANTHROPIC_API_KEY`` and ``OPENAI_API_KEY`` themselves, for
    the providers' own addresses only.
    """
    provider = os.environ.get("DEMO_LLM_PROVIDER", "scripted")
    current = LlmSettings()
    data = current.public_json()
    data.pop("api_key_set")
    data.update(
        provider=provider,
        model=os.environ.get("DEMO_LLM_MODEL", ""),
        base_url=os.environ.get("DEMO_LLM_BASE_URL", ""),
        api_key=os.environ.get("DEMO_LLM_API_KEY") or None,
    )
    try:
        return LlmSettings.from_json(data, current)
    except SettingsError as error:
        raise SystemExit(f"DEMO_LLM_* settings are invalid: {error}") from None


async def _read_json(request: Request) -> Any:
    """Reads a bounded JSON body."""
    if "application/json" not in request.headers.get("content-type", ""):
        raise _BadRequest("Send JSON", 415)
    body = await _read_body(request, MAX_JSON_BYTES)
    try:
        return json.loads(body)
    except ValueError:
        raise _BadRequest("The body is not valid JSON") from None


async def _read_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise _BadRequest("The request is too large", 413)
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise _BadRequest("The request is too large", 413)
    return bytes(body)


def _event(data: dict[str, Any]) -> bytes:
    """Encodes one server-sent event."""
    return b"data: " + json.dumps(data, ensure_ascii=False).encode() + b"\n\n"


def create_app(config: AppConfig) -> FastAPI:
    """Builds the application for one workspace."""
    workspace = Workspace(config.workspace)
    presets = policy_presets(workspace.folders())
    sandbox = McpSandbox(workspace, presets["analyst"])
    toolbox = Toolbox(workspace, sandbox)
    assistant = Assistant(sandbox, toolbox)
    state = {"llm": config.llm}

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await sandbox.start()
        try:
            yield
        finally:
            await assistant.close()
            await sandbox.close()

    app = FastAPI(
        title="Sandbox demo",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.sandbox = sandbox
    app.state.workspace = workspace

    # ------------------------------------------------------------------
    # Request checks
    # ------------------------------------------------------------------

    def _refuse(status: int, message: str) -> JSONResponse:
        return JSONResponse(
            {"error": message}, status_code=status, headers=SECURITY_HEADERS
        )

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = request.headers.get("host", "")
        name = host.rsplit(":", 1)[0] if not host.endswith("]") else host
        if name not in config.allowed_hosts:
            # A page on another site cannot reach the server through a
            # host name that resolves to this machine.
            return _refuse(400, "Unknown host name")
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            if origin and urlsplit(origin).netloc != host:
                return _refuse(403, "Cross-site request refused")
            if request.headers.get(REQUEST_HEADER) != "1":
                return _refuse(403, "Missing request header")
        if config.token:
            offered = request.query_params.get("token", "")
            if request.url.path == "/" and offered:
                if not hmac.compare_digest(offered, config.token):
                    return _refuse(401, "Wrong access token")
                response = RedirectResponse("/", status_code=303)
                response.set_cookie(
                    TOKEN_COOKIE, config.token, httponly=True, samesite="strict"
                )
                return response
            cookie = request.cookies.get(TOKEN_COOKIE, "")
            if not hmac.compare_digest(cookie, config.token):
                return _refuse(401, "Open the page with its access token")
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response

    @app.exception_handler(_BadRequest)
    async def bad_request(request: Request, error: _BadRequest):
        return _refuse(error.status, error.message)

    @app.exception_handler(SettingsError)
    async def bad_settings(request: Request, error: SettingsError):
        return _refuse(400, str(error))

    @app.exception_handler(WorkspaceError)
    async def bad_file(request: Request, error: WorkspaceError):
        return _refuse(400, str(error))

    @app.exception_handler(SandboxUnavailable)
    async def no_sandbox(request: Request, error: SandboxUnavailable):
        return _refuse(503, f"Sandbox server: {error}")

    # ------------------------------------------------------------------
    # Page and state
    # ------------------------------------------------------------------

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIRECTORY / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_DIRECTORY), name="static")

    def _files() -> list[dict[str, Any]]:
        return workspace.listing()

    def _policy_state() -> dict[str, Any]:
        return {
            "policy": sandbox.policy.to_json(),
            "sandbox": sandbox.status(),
            "description": sandbox.info.get("description", ""),
        }

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {"ok": True, "sandbox_connected": sandbox.status()["connected"]}

    @app.get("/api/state")
    async def get_state() -> dict[str, Any]:
        return {
            **_policy_state(),
            "llm": state["llm"].public_json(),
            "llm_options": {
                "effort_levels": list(EFFORT_LEVELS),
                "default_anthropic_model": DEFAULT_ANTHROPIC_MODEL,
            },
            "presets": {
                name: preset.to_json() for name, preset in presets.items()
            },
            "libraries": list(LIBRARY_NAMES),
            "folders": list(workspace.folders()),
            "files": _files(),
            "scenarios": [item.to_json() for item in scenarios.SCENARIOS],
            "rules": [rule.to_json() for rule in RULES],
            "tools": [
                {
                    "name": spec.name,
                    "description": spec.description,
                    "source": toolbox.source(spec.name),
                }
                for spec in toolbox.specs()
            ],
        }

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    @app.put("/api/policy")
    async def put_policy(request: Request) -> dict[str, Any]:
        policy = PolicySettings.from_json(
            await _read_json(request), workspace.folders()
        )
        await sandbox.apply(policy)
        return _policy_state()

    @app.put("/api/llm")
    async def put_llm(request: Request) -> dict[str, Any]:
        state["llm"] = LlmSettings.from_json(
            await _read_json(request), state["llm"]
        )
        return {"llm": state["llm"].public_json()}

    @app.post("/api/llm/test")
    async def test_llm() -> dict[str, Any]:
        """Sends one short message to the configured model."""
        try:
            session = open_session(
                state["llm"], "You are a connection test. Answer briefly.", ()
            )
            try:
                session.add_user("Reply with the single word: ready")
                reply = await session.complete()
            finally:
                await session.close()
        except ProviderError as error:
            return {"ok": False, "kind": error.kind, "message": error.message}
        return {
            "ok": True,
            "model": reply.model,
            "reply": (reply.text or reply.refusal or "")[:200],
        }

    # ------------------------------------------------------------------
    # Workspace files (the operator's view; not limited by the policy)
    # ------------------------------------------------------------------

    @app.get("/api/files")
    async def get_files() -> dict[str, Any]:
        return {"files": _files()}

    @app.get("/api/files/preview")
    async def preview_file(name: str, rows: int = 20) -> dict[str, Any]:
        return workspace.preview(name, rows)

    @app.get("/api/files/content")
    async def file_content(name: str) -> Response:
        data = workspace.read_bytes(name)
        suffix = Path(name).suffix.lower()
        headers = {"Content-Security-Policy": "sandbox; default-src 'none'"}
        if suffix in IMAGE_TYPES:
            return Response(
                data, media_type=IMAGE_TYPES[suffix], headers=headers
            )
        if suffix in TEXT_SUFFIXES:
            return Response(
                data, media_type="text/plain; charset=utf-8", headers=headers
            )
        headers["Content-Disposition"] = "attachment"
        return Response(
            data, media_type="application/octet-stream", headers=headers
        )

    @app.put("/api/files/upload")
    async def upload(
        request: Request, folder: str, name: str
    ) -> dict[str, Any]:
        data = await _read_body(request, MAX_UPLOAD_BYTES)
        saved = workspace.save_upload(folder, name, data)
        return {"saved": saved, "files": _files()}

    @app.post("/api/workspace/reset")
    async def reset_workspace() -> dict[str, Any]:
        workspace.reset()
        return {"files": _files()}

    # ------------------------------------------------------------------
    # Sandbox console and run history
    # ------------------------------------------------------------------

    @app.post("/api/console")
    async def console(request: Request) -> dict[str, Any]:
        """Runs code under the current policy without a model in between."""
        body = await _read_json(request)
        if type(body) is not dict or type(body.get("code")) is not str:
            raise _BadRequest('Send {"code": "..."}')
        try:
            result, run = await sandbox.run_python(
                {"code": body["code"]}, "console"
            )
        except SandboxToolError as error:
            raise _BadRequest(str(error)) from None
        return {"result": result, "run": run, "sandbox": sandbox.status()}

    @app.get("/api/runs")
    async def runs() -> dict[str, Any]:
        return {
            "runs": list(reversed(sandbox.history)),
            "sandbox": sandbox.status(),
        }

    # ------------------------------------------------------------------
    # Chat
    # ------------------------------------------------------------------

    @app.post("/api/chat")
    async def chat(request: Request) -> Response:
        body = await _read_json(request)
        if type(body) is not dict:
            raise _BadRequest("Send a JSON object")
        message = body.get("message")
        if type(message) is not str or not message.strip():
            raise _BadRequest("The message is empty")
        conversation = assistant.get(body.get("conversation_id"))
        if conversation is None:
            try:
                conversation = await assistant.open(state["llm"])
            except ProviderError as error:
                return _refuse(
                    429 if error.kind == "busy" else 400, error.message
                )

        async def stream() -> AsyncIterator[bytes]:
            yield _event(
                {
                    "type": "conversation",
                    "id": conversation.id,
                    "provider": conversation.llm.provider,
                    "model": conversation.llm.model,
                }
            )
            async for event in assistant.turn(conversation, message):
                yield _event(event)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"X-Accel-Buffering": "no"},
        )

    return app
