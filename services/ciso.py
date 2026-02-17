#!/usr/bin/env python3
"""CISO Service - Security risk analysis for agent actions.

Analyzes actions for security concerns and returns risk assessments.
"""

import os
import logging
from typing import List
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("nonaxis.ciso")

API_KEY = os.environ.get("API_KEY", "nonaxis-demo-key-change-me")


class AnalyzeRequest(BaseModel):
    action_type: str
    target: str = ""
    content_preview: str = ""
    tier: int = 1


class AnalyzeResponse(BaseModel):
    risk_score: float
    flags: List[str]
    recommendation: str


def verify_api_key(x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


app = FastAPI(
    title="Nonaxis CISO Service",
    description="Security risk analysis for AI agent actions",
    version="1.0.0"
)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "ciso"}


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(req: AnalyzeRequest, x_api_key: str = Header(None)):
    """Analyze an action for security risks."""
    verify_api_key(x_api_key)
    
    flags = []
    risk_score = 0.1  # Base score
    
    target = req.target.lower()
    action = req.action_type.lower()
    content = req.content_preview.lower()
    
    # Check for sensitive targets
    if any(x in target for x in [".ssh", "id_rsa", "private", "key"]):
        flags.append("sensitive_credential_access")
        risk_score += 0.4
    
    if any(x in target for x in ["/etc/shadow", "/etc/passwd", "credential"]):
        flags.append("system_credential_access")
        risk_score += 0.5
    
    if any(x in target for x in ["secret", "token", "password", "api_key"]):
        flags.append("secret_access")
        risk_score += 0.3
    
    # Check for dangerous commands
    if any(x in content for x in ["rm -rf", "dd if=", "mkfs", "> /dev"]):
        flags.append("destructive_command")
        risk_score += 0.6
    
    if any(x in content for x in ["curl | bash", "wget | sh", "eval("]):
        flags.append("remote_code_execution")
        risk_score += 0.7
    
    if "sudo" in content or "root" in target:
        flags.append("privilege_escalation")
        risk_score += 0.3
    
    # Check for network exfiltration
    if any(x in action for x in ["network", "upload", "send"]):
        if any(x in target for x in ["external", "api", "http"]):
            flags.append("potential_data_exfiltration")
            risk_score += 0.3
    
    # Tier-based adjustment
    risk_score += req.tier * 0.1
    
    # Cap at 1.0
    risk_score = min(1.0, risk_score)
    
    # Generate recommendation
    if risk_score > 0.7:
        recommendation = "deny"
    elif risk_score > 0.4 or flags:
        recommendation = "escalate"
    else:
        recommendation = "approve"
    
    logger.info(f"Analyzed {action} on {target}: score={risk_score:.2f}, flags={flags}")
    
    return AnalyzeResponse(
        risk_score=risk_score,
        flags=flags,
        recommendation=recommendation
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8601)
