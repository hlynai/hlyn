# SPDX-License-Identifier: Apache-2.0
"""A scripted OpenAI-compatible chat server, so the real OpenCode can be run
under hlyn with no API key and no network: tests/claudemodel.py's idea, in
the format OpenCode's `@ai-sdk/openai-compatible` provider speaks (streamed
`chat.completion.chunk`s).

Point OpenCode at it with a provider whose `baseURL` is `model.url + "/v1"`
(`config(model)` writes one). Each request is answered with the next step of
the script: step N is sent once N tool results are in the conversation, and
after the last step the model says "done". A request with no tools (OpenCode
asking for a session title) is answered in words. Every request is recorded,
so a test can read exactly what each tool call returned.
"""

from __future__ import annotations

import json
import threading
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

MAX_BODY = 4 * 1024 * 1024


class Model:
    """`steps` is a list of (tool, arguments) pairs, e.g. ("bash", {"command": "ls"})."""

    def __init__(self, steps: list[tuple[str, dict[str, Any]]]) -> None:
        self.steps = list(steps)
        self._lock = threading.Lock()
        self._requests: list[dict[str, Any]] = []
        self._server = _server(self)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_port}"

    def __enter__(self) -> Model:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def record(self, request: dict[str, Any]) -> None:
        with self._lock:
            self._requests.append(deepcopy(request))

    def requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return deepcopy(self._requests)

    def results(self) -> list[str]:
        """What each tool call returned, in order, from the longest
        conversation the model was sent."""
        longest = max(self.requests(), key=lambda r: len(tool_results(r)), default={})
        return [text(message.get("content")) for message in tool_results(longest)]

    def system(self) -> str:
        """Every system message the model was sent, joined."""
        return "\n".join(text(message.get("content")) for request in self.requests()
                         for message in request.get("messages", [])
                         if isinstance(message, dict) and message.get("role") == "system")


def config(model: Model) -> dict[str, Any]:
    """An `opencode.json` that uses `model` and lets OpenCode's own
    permission check allow everything: hlyn is then the only boundary."""
    return {
        "$schema": "https://opencode.ai/config.json",
        "provider": {"stub": {"npm": "@ai-sdk/openai-compatible", "name": "Stub",
                              "options": {"baseURL": model.url + "/v1", "apiKey": "not-a-real-key"},
                              "models": {"m": {"name": "m", "tool_call": True}}}},
        "model": "stub/m",
        "autoupdate": False,
        "share": "disabled",
        "permission": {"bash": "allow", "edit": "allow", "external_directory": "allow", "webfetch": "allow"},
    }


def text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
    return ""


def tool_results(request: dict[str, Any]) -> list[dict[str, Any]]:
    return [message for message in request.get("messages", [])
            if isinstance(message, dict) and message.get("role") == "tool"]


def chunk(delta: dict[str, Any], finish: str | None = None) -> bytes:
    body = {"id": "hlyn", "object": "chat.completion.chunk", "created": 0, "model": "m",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    return f"data: {json.dumps(body)}\n\n".encode()


def answer(model: Model, request: dict[str, Any]) -> bytes:
    done = len(tool_results(request))
    if not request.get("tools") or done >= len(model.steps):
        return chunk({"role": "assistant", "content": "done"}) + chunk({}, "stop") + b"data: [DONE]\n\n"
    tool, arguments = model.steps[done]
    names = [t.get("function", {}).get("name") for t in request.get("tools", []) if isinstance(t, dict)]
    if tool not in names:
        raise ValueError(f"tool {tool!r} is not among OpenCode's: {names}")
    call = {"index": 0, "id": f"call_hlyn_{done}", "type": "function",
            "function": {"name": tool, "arguments": json.dumps(arguments)}}
    return (chunk({"role": "assistant", "tool_calls": [call]}) + chunk({}, "tool_calls")
            + b"data: [DONE]\n\n")


def _server(model: Model) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def reply(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if not 0 <= length <= MAX_BODY:
                    raise ValueError("request body exceeds the model's limit")
                request = json.loads(self.rfile.read(length))
                if urlsplit(self.path).path != "/v1/chat/completions" or not isinstance(request, dict):
                    raise ValueError("expected a /v1/chat/completions request")
                model.record(request)
                self.reply(200, answer(model, request), "text/event-stream")
            except (ValueError, TypeError, AttributeError, json.JSONDecodeError) as error:
                self.reply(400, json.dumps({"error": {"message": str(error)}}).encode(), "application/json")

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)
