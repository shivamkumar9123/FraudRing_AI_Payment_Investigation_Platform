"""
FastAPI Router for the FraudRing AI Investigation Assistant (`/ai/*`).
Includes Pydantic validation, sliding-window rate limiting, SSE streaming,
ChromaDB RAG telemetry, conversation persistence, and PDF report export.
"""
import time
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from backend.ai_assistant.assistant_service import (
    get_suggested_questions,
    run_chat_turn,
    stream_chat_turn,
)
from backend.ai_assistant.conversation_service import (
    delete_conversation,
    get_conversation,
    list_conversations,
)
from backend.ai_assistant.llm_provider import get_provider_status
from backend.ai_assistant.rag_service import rag_service
from backend.ai_assistant.report_service import (
    generate_investigation_report,
    get_cached_report,
    render_report_pdf_bytes,
)
from backend.ai_assistant.tool_registry import TOOL_DEFINITIONS

router = APIRouter(prefix="/ai", tags=["AI Investigation Assistant"])

# Lightweight sliding-window rate limiter (45 requests per 60s per client IP)
_RATE_WINDOW_SEC = 60.0
_RATE_MAX_REQUESTS = 45
_CLIENT_TIMESTAMPS: Dict[str, deque] = defaultdict(deque)


def _enforce_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "local"
    now = time.monotonic()
    q = _CLIENT_TIMESTAMPS[client_ip]
    while q and now - q[0] > _RATE_WINDOW_SEC:
        q.popleft()
    if len(q) >= _RATE_MAX_REQUESTS:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded for AI Investigation Assistant. Please wait briefly and retry.",
        )
    q.append(now)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    conversation_id: Optional[str] = Field(None, max_length=64)
    stream: bool = Field(False, description="When true, streams response as Server-Sent Events (SSE).")


class ReportRequest(BaseModel):
    target_id: Optional[str] = Field(None, max_length=80)
    scope: str = Field("full", pattern="^(full|group|account|transaction)$")


@router.get("/health")
def ai_health():
    """Health & readiness diagnostics for LLM provider, ChromaDB RAG, and Tool Registry."""
    return {
        "status": "ok",
        "llm": get_provider_status(),
        "rag": rag_service.stats(),
        "tools_registered": len(TOOL_DEFINITIONS),
        "tool_names": [t["name"] for t in TOOL_DEFINITIONS],
    }


@router.get("/suggestions")
def ai_suggestions():
    """Returns curated investigative starter prompts."""
    return {"suggestions": get_suggested_questions()}


@router.post("/chat")
async def ai_chat(payload: ChatRequest, request: Request):
    """Send an investigative question to the FraudRing AI Assistant (standard or SSE stream)."""
    _enforce_rate_limit(request)
    try:
        if payload.stream:
            return StreamingResponse(
                stream_chat_turn(
                    message=payload.message,
                    conversation_id=payload.conversation_id,
                ),
                media_type="text/event-stream",
            )
        return run_chat_turn(
            message=payload.message,
            conversation_id=payload.conversation_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/conversations")
def ai_list_conversations():
    """List persisted investigation chat threads."""
    return {"conversations": list_conversations()}


@router.get("/conversations/{conversation_id}")
def ai_get_conversation(conversation_id: str):
    """Retrieve full message history for a conversation thread."""
    conv = get_conversation(conversation_id)
    if not conv:
        raise HTTPException(status_code=404, detail=f"Conversation '{conversation_id}' not found.")
    return conv


@router.delete("/conversations/{conversation_id}")
def ai_delete_conversation(conversation_id: str):
    """Delete a stored investigation conversation."""
    deleted = delete_conversation(conversation_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Conversation '{conversation_id}' not found.")
    return {"deleted": True, "conversation_id": conversation_id}


@router.post("/investigation-report")
def ai_generate_investigation_report(payload: ReportRequest, request: Request):
    """Generate a formal multi-section investigation report backed by live ML, SHAP, and Neo4j data."""
    _enforce_rate_limit(request)
    try:
        report = generate_investigation_report(target_id=payload.target_id, scope=payload.scope)
        return report
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/investigation-report/{report_id}/pdf")
def ai_download_report_pdf(report_id: str):
    """Export a generated investigation report as a formatted PDF file."""
    report = get_cached_report(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found or expired.")
    pdf_bytes = render_report_pdf_bytes(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="FraudRing_Report_{report_id}.pdf"'},
    )
