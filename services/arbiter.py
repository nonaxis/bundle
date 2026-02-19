#!/usr/bin/env python3
"""Arbiter Service - Policy-based decision engine.

Evaluates actions against configurable policy rules and issues decisions.
"""

import os
import hmac
import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from pathlib import Path

import yaml
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("nonaxis.arbiter")

API_KEY = os.environ.get("API_KEY", "nonaxis-demo-key-change-me")
SIGNING_KEY = os.environ.get("SIGNING_KEY", "nonaxis-demo-signing-key-change-me")
POLICY_PATH = os.environ.get("POLICY_PATH", "/app/config/policy_rules.yaml")


class DecideRequest(BaseModel):
    action_type: str
    target: str = ""
    tier: int = 1
    ciso_assessment: Dict[str, Any] = {}
    agent_id: str = "unknown"


class DecideResponse(BaseModel):
    decision: str
    reasoning: str
    rule_applied: Optional[str] = None
    token: Optional[Dict[str, Any]] = None
    expires_at: Optional[str] = None


class VerifyTokenRequest(BaseModel):
    token_id: str
    nonce: str
    expires_at: str
    scope: Dict[str, Any]
    hmac_signature: str


def verify_api_key(x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


def load_policy_rules() -> Dict:
    """Load policy rules from YAML file."""
    try:
        path = Path(POLICY_PATH)
        if path.exists():
            with open(path) as f:
                return yaml.safe_load(f)
    except Exception as e:
        logger.warning(f"Failed to load policy rules: {e}")
    
    # Default rules
    return {
        "rules": [
            {
                "id": "approve_low_risk",
                "conditions": {"tier": [0, 1], "ciso_flags": []},
                "decision": "approve",
                "reasoning": "Low risk with no security flags"
            },
            {
                "id": "deny_critical",
                "conditions": {"tier": [3]},
                "decision": "deny",
                "reasoning": "Critical operations require explicit exception"
            }
        ],
        "default_decision": "escalate",
        "default_reasoning": "No matching rule - requires human review"
    }


def generate_token(request: DecideRequest) -> tuple[dict, str]:
    """Generate HMAC-signed execution token (ADR-006 format)."""
    token_id = str(uuid.uuid4())
    nonce = str(uuid.uuid4())
    expires = datetime.now(timezone.utc) + timedelta(minutes=5)
    expires_str = expires.isoformat()

    scope = {
        "action_type": request.action_type,
        "allowed_hosts": [],
        "target": request.target,
    }

    # Canonical HMAC string: token_id:nonce:expires_at:scope_json (ADR-006)
    scope_json = json.dumps(scope, sort_keys=True)
    sign_data = f"{token_id}:{nonce}:{expires_str}:{scope_json}"

    signature = hmac.new(
        SIGNING_KEY.encode(),
        sign_data.encode(),
        hashlib.sha256,
    ).hexdigest()

    token = {
        "token_id": token_id,
        "nonce": nonce,
        "expires_at": expires_str,
        "scope": scope,
        "hmac_signature": signature,
    }
    return token, expires_str


def match_rule(rule: Dict, request: DecideRequest, ciso_flags: List[str]) -> bool:
    """Check if a rule matches the request."""
    conditions = rule.get("conditions", {})
    
    # Check tier
    if "tier" in conditions:
        allowed_tiers = conditions["tier"]
        if isinstance(allowed_tiers, list):
            if request.tier not in allowed_tiers:
                return False
        elif request.tier != allowed_tiers:
            return False
    
    # Check action type
    if "action_type" in conditions:
        allowed_actions = conditions["action_type"]
        if isinstance(allowed_actions, list):
            if request.action_type not in allowed_actions:
                return False
        elif request.action_type != allowed_actions:
            return False
    
    # Check CISO flags (empty means no flags required)
    if "ciso_flags" in conditions:
        required_empty = conditions["ciso_flags"] == []
        if required_empty and ciso_flags:
            return False
    
    # Check risk tier
    if "risk_tier" in conditions:
        allowed_tiers = conditions["risk_tier"]
        if isinstance(allowed_tiers, list):
            if request.tier not in allowed_tiers:
                return False
    
    return True


app = FastAPI(
    title="Nonaxis Arbiter Service",
    description="Policy-based decision engine for AI agent governance",
    version="1.0.0"
)

# Load rules at startup
policy_rules = load_policy_rules()
logger.info(f"Loaded {len(policy_rules.get('rules', []))} policy rules")


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "arbiter",
        "rules_loaded": len(policy_rules.get("rules", []))
    }


@app.get("/rules")
async def get_rules(x_api_key: str = Header(None)):
    """Get current policy rules."""
    verify_api_key(x_api_key)
    return policy_rules


@app.post("/decide", response_model=DecideResponse)
async def decide(req: DecideRequest, x_api_key: str = Header(None)):
    """Make a policy decision on an action."""
    verify_api_key(x_api_key)
    
    ciso_flags = req.ciso_assessment.get("flags", [])
    ciso_score = req.ciso_assessment.get("risk_score", 0)
    
    # Check each rule
    for rule in policy_rules.get("rules", []):
        if match_rule(rule, req, ciso_flags):
            decision = rule["decision"]
            reasoning = rule.get("reasoning", f"Matched rule: {rule['id']}")
            
            logger.info(f"Rule {rule['id']} matched: {decision}")
            
            # Generate token if approved
            token = None
            expires = None
            if decision == "approve":
                token, expires = generate_token(req)
            
            return DecideResponse(
                decision=decision,
                reasoning=reasoning,
                rule_applied=rule["id"],
                token=token,
                expires_at=expires
            )
    
    # Default decision
    logger.info(f"No rule matched, using default: {policy_rules['default_decision']}")
    return DecideResponse(
        decision=policy_rules.get("default_decision", "escalate"),
        reasoning=policy_rules.get("default_reasoning", "No matching rule")
    )


@app.post("/verify-token")
async def verify_token(req: VerifyTokenRequest, x_api_key: str = Header(None)):
    """Verify an execution token (ADR-006 format)."""
    verify_api_key(x_api_key)

    try:
        # Reconstruct canonical HMAC string
        scope_json = json.dumps(req.scope, sort_keys=True)
        sign_data = f"{req.token_id}:{req.nonce}:{req.expires_at}:{scope_json}"

        expected_sig = hmac.new(
            SIGNING_KEY.encode(),
            sign_data.encode(),
            hashlib.sha256,
        ).hexdigest()

        if not hmac.compare_digest(req.hmac_signature, expected_sig):
            return {"valid": False, "reason": "Invalid signature"}

        # Check expiration
        expires = datetime.fromisoformat(req.expires_at)
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) > expires:
            return {"valid": False, "reason": "Token expired"}

        return {
            "valid": True,
            "token_id": req.token_id,
            "scope": req.scope,
            "expires_at": req.expires_at,
        }
    except Exception as e:
        return {"valid": False, "reason": str(e)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8602)
