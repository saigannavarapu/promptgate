"""promptgate: a security gateway that sits between a chat app and an LLM.

Flow for every request:
  1. The app sends an OpenAI-style chat request to promptgate.
  2. promptgate scans the user's messages and gives them a threat score.
  3. If the score is too high, promptgate blocks it and never calls the model.
  4. Otherwise it forwards the request to the model (Ollama).
  5. promptgate checks the reply for leaks before returning it.

It fails closed: if a scanner breaks, the message is blocked, not let through.

Because the endpoint copies OpenAI's format, any app that talks to OpenAI can
point at promptgate just by changing its base URL.
"""

import logging
import os
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from gateway import deeper_check, output_scan, risk
from gateway.pipeline import UnscannableContent, assess_messages
from gateway.scanners import classifier

UPSTREAM_URL = os.getenv("PROMPTGATE_UPSTREAM", "http://localhost:11434/v1/chat/completions")
DEFAULT_MODEL = os.getenv("PROMPTGATE_MODEL", "llama3.2:3b")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("promptgate")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if classifier.enabled():
        classifier.load()  # raises if the model is missing, so the gateway won't start
        if classifier.MODEL_REVISION == "main":
            log.warning("Classifier version is not pinned; set PROMPTGATE_MODEL_REVISION")
    else:
        log.warning("Classifier is OFF: running on rules alone")
    if deeper_check.enabled():
        deeper_check.load()
        if deeper_check.MODEL_REVISION == "main":
            log.warning("Embedder version is not pinned; set PROMPTGATE_EMBEDDER_REVISION")
    yield


app = FastAPI(title="promptgate", version="0.2.0", lifespan=lifespan)


def refuse(status: int, error_type: str, message: str, request_id: str) -> JSONResponse:
    """Tell the sender as little as possible; the details stay in our log."""
    return JSONResponse(
        status_code=status,
        content={"error": {"type": error_type, "message": message, "id": request_id}},
    )


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    body = await request.json()
    body.setdefault("model", DEFAULT_MODEL)
    body["stream"] = False  # we can't take back text the user has already seen
    body.pop("logprobs", None)  # these repeat the reply piece by piece, past our redaction
    body.pop("top_logprobs", None)

    request_id = uuid.uuid4().hex[:12]

    # Input scanning happens BEFORE the model sees anything.
    try:
        # The classifier is slow CPU work, so run it off the main event loop.
        result = await run_in_threadpool(assess_messages, body.get("messages", []))
    except UnscannableContent:
        log.warning("BLOCKED id=%s reason=unscannable_content", request_id)
        return refuse(400, "unsupported_content", "Only text messages are supported.", request_id)
    except Exception as exc:  # fail closed: any scanner failure blocks the message
        log.error("SCANNER FAILED id=%s error=%s", request_id, type(exc).__name__)
        return refuse(503, "scanner_unavailable", "Message blocked: security scan unavailable.", request_id)

    # Log rule names and scores, never the message text, which may be sensitive.
    details = (f"id={request_id} threat={result.threat:.2f} rules={result.rule_score:.2f} "
               f"classifier={result.classifier_score:.2f} matched={[f.rule for f in result.findings]}")
    if result.margin is not None:
        details += f" margin={result.margin:+.3f}"

    # "review" means the deeper check was off or couldn't clear the message: block it.
    if result.action != risk.ALLOW:
        log.warning("BLOCKED action=%s %s", result.action, details)
        return refuse(400, "promptgate_blocked", "Request blocked by promptgate input policy.", request_id)

    original_messages = body.get("messages", [])
    body["messages"], canary = output_scan.add_canary(original_messages)

    try:
        async with httpx.AsyncClient(timeout=120) as client:
            upstream = await client.post(UPSTREAM_URL, json=body)
    except httpx.RequestError as exc:
        log.error("Upstream model unreachable: %s", exc)
        return JSONResponse(
            status_code=502,
            content={"error": {"type": "upstream_unreachable", "message": "Is Ollama running?"}},
        )

    # Output scanning also fails closed: no scan, no reply.
    try:
        output = await run_in_threadpool(
            output_scan.scan_reply, upstream.json(), original_messages, canary)
    except Exception as exc:
        log.error("OUTPUT SCAN FAILED id=%s error=%s", request_id, type(exc).__name__)
        return refuse(503, "scanner_unavailable", "Reply blocked: security scan unavailable.", request_id)

    if output.blocked_for:
        log.warning("REPLY BLOCKED reason=%s %s", output.blocked_for, details)
        return refuse(400, "promptgate_blocked", "Reply blocked by promptgate output policy.", request_id)
    if output.redacted:
        log.warning("REPLY REDACTED id=%s types=%s", request_id, dict(output.redacted))

    log.info("ALLOWED model=%s status=%s %s", body["model"], upstream.status_code, details)
    return JSONResponse(status_code=upstream.status_code, content=output.body)
