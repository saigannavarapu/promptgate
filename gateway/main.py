"""promptgate: a security gateway that sits between a chat app and an LLM.

Flow for every request:
  1. The app sends an OpenAI-style chat request to promptgate.
  2. promptgate scans the user's messages.
  3. If a scanner flags it, promptgate blocks it and never calls the model.
  4. Otherwise it forwards the request to the model (Ollama) and returns the reply.

Because the endpoint copies OpenAI's format, any app that talks to OpenAI can
point at promptgate just by changing its base URL.
"""

import logging
import os

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from gateway.scanners.injection_rules import scan_messages

UPSTREAM_URL = os.getenv("PROMPTGATE_UPSTREAM", "http://localhost:11434/v1/chat/completions")
DEFAULT_MODEL = os.getenv("PROMPTGATE_MODEL", "llama3.2:3b")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("promptgate")

app = FastAPI(title="promptgate", version="0.1.0")


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    body = await request.json()
    body.setdefault("model", DEFAULT_MODEL)
    body["stream"] = False  # streaming comes later; v0 scans whole replies

    # Input scanning happens BEFORE the model sees anything.
    findings = scan_messages(body.get("messages", []))
    if findings:
        log.warning("BLOCKED %s", [f.rule for f in findings])
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "type": "promptgate_blocked",
                    "message": "Request blocked by promptgate input policy.",
                    "findings": [f.as_dict() for f in findings],
                }
            },
        )

    try:
        async with httpx.AsyncClient(timeout=120) as client:
            upstream = await client.post(UPSTREAM_URL, json=body)
    except httpx.RequestError as exc:
        log.error("Upstream model unreachable: %s", exc)
        return JSONResponse(
            status_code=502,
            content={"error": {"type": "upstream_unreachable", "message": "Is Ollama running?"}},
        )

    log.info("ALLOWED model=%s status=%s", body["model"], upstream.status_code)
    return JSONResponse(status_code=upstream.status_code, content=upstream.json())
