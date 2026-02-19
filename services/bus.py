#!/usr/bin/env python3
"""Governance Bus - Central routing for all agent actions.

This is a minimal demo implementation. Full implementation at:
https://github.com/nonaxis/protocol
"""

import os
import uuid
import httpx
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, Field

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("nonaxis.bus")

# Config
CISO_URL = os.environ.get("CISO_URL", "http://ciso:8601")
ARBITER_URL = os.environ.get("ARBITER_URL", "http://arbiter:8602")
AUDIT_URL = os.environ.get("AUDIT_URL", "http://audit:8603")
API_KEY = os.environ.get("API_KEY", "nonaxis-demo-key-change-me")

# In-memory audit log for demo
audit_log: List[Dict[str, Any]] = []


class ClassifyRequest(BaseModel):
    action_type: str
    target: str = ""
    content_preview: str = ""


class ClassifyResponse(BaseModel):
    action_type: str
    tier: int
    tier_name: str
    governance_required: bool


class SubmitRequest(BaseModel):
    action_type: str
    target: str = ""
    content_preview: str = ""
    agent_id: str = "unknown"
    classification: Optional[Dict] = None


class SubmitResponse(BaseModel):
    request_id: str
    decision: str
    decision_type: str
    reasoning: str
    timestamp: str
    token: Optional[str] = None


def verify_api_key(x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"🚀 Governance Bus starting")
    logger.info(f"   CISO: {CISO_URL}")
    logger.info(f"   Arbiter: {ARBITER_URL}")
    logger.info(f"   Audit: {AUDIT_URL}")
    yield
    logger.info("Governance Bus shutting down")


app = FastAPI(
    title="Nonaxis Governance Bus",
    description="Central API for AI agent governance",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "governance-bus"}


@app.get("/governance/status")
async def status(x_api_key: str = Header(None)):
    """Check status of all governance services."""
    verify_api_key(x_api_key)
    services = {}
    async with httpx.AsyncClient(timeout=5) as client:
        for name, url in [("ciso", CISO_URL), ("arbiter", ARBITER_URL), ("audit", AUDIT_URL)]:
            try:
                resp = await client.get(f"{url}/health")
                services[name] = "healthy" if resp.status_code == 200 else "unhealthy"
            except Exception:
                services[name] = "unreachable"
    
    return {
        "bus": "healthy",
        "services": services,
        "all_healthy": all(s == "healthy" for s in services.values())
    }


@app.post("/governance/classify", response_model=ClassifyResponse)
async def classify(req: ClassifyRequest, x_api_key: str = Header(None)):
    """Classify an action's risk tier."""
    verify_api_key(x_api_key)
    
    # Risk tier classification logic
    action = req.action_type.lower()
    target = req.target.lower()
    
    # Tier 3: Critical
    if any(x in action for x in ["exec_destructive", "file_delete"]) or \
       any(x in target for x in [".ssh", "shadow", "passwd", "key", "secret", "credential"]):
        tier, name = 3, "critical"
    # Tier 2: Sensitive
    elif any(x in action for x in ["file_write", "exec_unfamiliar", "network"]) or \
         any(x in target for x in ["config", "etc", "home", "private"]):
        tier, name = 2, "sensitive"
    # Tier 1: Standard
    elif any(x in action for x in ["file_read", "exec_familiar"]):
        tier, name = 1, "standard"
    # Tier 0: Passive
    else:
        tier, name = 0, "passive"
    
    return ClassifyResponse(
        action_type=req.action_type,
        tier=tier,
        tier_name=name,
        governance_required=tier > 0
    )


@app.post("/governance/submit", response_model=SubmitResponse)
async def submit(req: SubmitRequest, x_api_key: str = Header(None)):
    """Submit an action for governance review."""
    verify_api_key(x_api_key)
    
    request_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    
    # Step 1: Classify if not already done
    if not req.classification:
        classification = await classify(
            ClassifyRequest(
                action_type=req.action_type,
                target=req.target,
                content_preview=req.content_preview
            ),
            x_api_key
        )
        tier = classification.tier
    else:
        tier = req.classification.get("tier", 1)
    
    # Step 2: Get CISO assessment
    ciso_available = False
    ciso_assessment = {"risk_score": 0.5, "flags": ["ciso_unavailable"]}
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                f"{CISO_URL}/analyze",
                json={
                    "action_type": req.action_type,
                    "target": req.target,
                    "content_preview": req.content_preview,
                    "tier": tier
                },
                headers={"X-API-Key": API_KEY}
            )
            if resp.status_code == 200:
                ciso_assessment = resp.json()
                ciso_available = True
    except Exception as e:
        logger.warning(f"CISO unreachable: {e}")

    # Fail-closed: if CISO is down and tier >= 2, escalate immediately (ADR-008)
    if not ciso_available and tier >= 2:
        decision = "escalate"
        reasoning = "CISO unavailable — fail-closed for Tier 2+ actions"
        audit_entry = {
            "request_id": request_id,
            "timestamp": timestamp,
            "action_type": req.action_type,
            "target": req.target,
            "agent_id": req.agent_id,
            "tier": tier,
            "decision": decision,
            "reasoning": reasoning,
            "ciso_risk_score": 0,
        }
        audit_log.insert(0, audit_entry)
        if len(audit_log) > 1000:
            audit_log.pop()
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                await client.post(f"{AUDIT_URL}/log", json=audit_entry, headers={"X-API-Key": API_KEY})
        except Exception:
            pass
        return SubmitResponse(
            request_id=request_id, decision=decision, decision_type=decision,
            reasoning=reasoning, timestamp=timestamp, token=None,
        )
    
    # Step 3: Get Arbiter decision
    decision = "escalate"
    reasoning = "Default: requires human review"
    token = None
    
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                f"{ARBITER_URL}/decide",
                json={
                    "action_type": req.action_type,
                    "target": req.target,
                    "tier": tier,
                    "ciso_assessment": ciso_assessment,
                    "agent_id": req.agent_id
                },
                headers={"X-API-Key": API_KEY}
            )
            if resp.status_code == 200:
                arbiter_resp = resp.json()
                decision = arbiter_resp.get("decision", "escalate")
                reasoning = arbiter_resp.get("reasoning", "Policy decision")
                token = arbiter_resp.get("token")
    except Exception as e:
        logger.warning(f"Arbiter unreachable: {e}")
    
    # Step 4: Log to audit
    audit_entry = {
        "request_id": request_id,
        "timestamp": timestamp,
        "action_type": req.action_type,
        "target": req.target,
        "agent_id": req.agent_id,
        "tier": tier,
        "decision": decision,
        "reasoning": reasoning,
        "ciso_risk_score": ciso_assessment.get("risk_score", 0)
    }
    
    # Store locally
    audit_log.insert(0, audit_entry)
    if len(audit_log) > 1000:
        audit_log.pop()
    
    # Forward to audit service
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(
                f"{AUDIT_URL}/log",
                json=audit_entry,
                headers={"X-API-Key": API_KEY}
            )
    except Exception as e:
        logger.warning(f"Audit service unreachable: {e}")
    
    return SubmitResponse(
        request_id=request_id,
        decision=decision,
        decision_type=decision,
        reasoning=reasoning,
        timestamp=timestamp,
        token=token
    )


@app.get("/governance/audit")
async def get_audit(limit: int = 50, x_api_key: str = Header(None)):
    """Get recent audit entries."""
    verify_api_key(x_api_key)
    return {"entries": audit_log[:limit]}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8600)
