from __future__ import annotations
import json
import time
from typing import Optional

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from nano_guard.guard import Guard, GuardViolationError


def create_middleware_app(guard: Guard, upstream: str) -> FastAPI:
    app = FastAPI(title="nano-guard middleware")
    client = httpx.AsyncClient(base_url=upstream, timeout=120.0)

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "nano-guard", "upstream": upstream}

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
    async def proxy(path: str, request: Request):
        body = await request.body()
        content_type = request.headers.get("content-type", "")

        # Only inspect JSON POST requests (LLM API calls)
        if request.method == "POST" and "application/json" in content_type and body:
            try:
                payload = json.loads(body)
                prompt_text = _extract_prompt(payload)

                if prompt_text:
                    t0 = time.perf_counter()
                    result = guard.scan(prompt_text)
                    scan_ms = (time.perf_counter() - t0) * 1000

                    if result.blocked:
                        return JSONResponse(
                            status_code=400,
                            content={
                                "error": {
                                    "type": "guard_violation",
                                    "message": f"Request blocked by nano-guard: {result.block_reason}",
                                    "violations": result.summary()["violations"],
                                    "scan_ms": round(scan_ms, 2),
                                }
                            },
                            headers={"X-Guard-Blocked": "true", "X-Guard-Reason": result.block_reason or ""},
                        )

                    # Replace body with redacted text if changed
                    if result.redacted_text != prompt_text:
                        payload = _replace_prompt(payload, result.redacted_text)
                        body = json.dumps(payload).encode()

            except (json.JSONDecodeError, Exception):
                pass  # Non-JSON or parse error → pass through

        # Forward to upstream
        headers = {
            k: v for k, v in request.headers.items()
            if k.lower() not in ("host", "content-length")
        }
        if body:
            headers["content-length"] = str(len(body))

        upstream_response = await client.request(
            method=request.method,
            url=f"/{path}",
            headers=headers,
            params=dict(request.query_params),
            content=body,
        )

        response_body = upstream_response.content

        # Scan response body for PII/secrets leakage
        if "application/json" in upstream_response.headers.get("content-type", ""):
            try:
                resp_payload = json.loads(response_body)
                resp_text = _extract_response_text(resp_payload)
                if resp_text:
                    resp_result = guard.scan(resp_text)
                    if resp_result.blocked:
                        return JSONResponse(
                            status_code=400,
                            content={
                                "error": {
                                    "type": "guard_output_violation",
                                    "message": "Response blocked by nano-guard (output contains sensitive data)",
                                    "violations": resp_result.summary()["violations"],
                                }
                            },
                            headers={"X-Guard-Output-Blocked": "true"},
                        )
                    if resp_result.redacted_text != resp_text:
                        resp_payload = _replace_response_text(resp_payload, resp_result.redacted_text)
                        response_body = json.dumps(resp_payload).encode()
            except Exception:
                pass

        response_headers = dict(upstream_response.headers)
        response_headers.pop("content-encoding", None)
        response_headers.pop("transfer-encoding", None)
        response_headers["content-length"] = str(len(response_body))

        return Response(
            content=response_body,
            status_code=upstream_response.status_code,
            headers=response_headers,
        )

    return app


def _extract_prompt(payload: dict) -> Optional[str]:
    parts = []
    # Anthropic: messages array
    if "messages" in payload:
        for msg in payload.get("messages", []):
            content = msg.get("content", "")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "text":
                        parts.append(block.get("text", ""))
    # Anthropic: system prompt
    if "system" in payload:
        sys = payload["system"]
        if isinstance(sys, str):
            parts.append(sys)
        elif isinstance(sys, list):
            for block in sys:
                if isinstance(block, dict) and block.get("type") == "text":
                    parts.append(block.get("text", ""))
    # OpenAI: prompt field
    if "prompt" in payload and isinstance(payload["prompt"], str):
        parts.append(payload["prompt"])
    return "\n".join(parts) if parts else None


def _replace_prompt(payload: dict, new_text: str) -> dict:
    if "messages" in payload and payload["messages"]:
        last = payload["messages"][-1]
        if isinstance(last.get("content"), str):
            last["content"] = new_text
    return payload


def _extract_response_text(payload: dict) -> Optional[str]:
    # Anthropic response
    if "content" in payload and isinstance(payload["content"], list):
        texts = [b.get("text", "") for b in payload["content"] if isinstance(b, dict) and b.get("type") == "text"]
        return "\n".join(texts) if texts else None
    # OpenAI response
    choices = payload.get("choices", [])
    if choices:
        msg = choices[0].get("message", {})
        return msg.get("content", "")
    return None


def _replace_response_text(payload: dict, new_text: str) -> dict:
    if "content" in payload and isinstance(payload["content"], list):
        for block in payload["content"]:
            if isinstance(block, dict) and block.get("type") == "text":
                block["text"] = new_text
                break
    elif "choices" in payload and payload["choices"]:
        payload["choices"][0]["message"]["content"] = new_text
    return payload
