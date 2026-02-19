#!/usr/bin/env python3
"""Audit Service - Tamper-evident logging for all governance decisions.

Maintains an append-only, hash-chained audit log of all agent actions.
"""

import os
import json
import hashlib
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("nonaxis.audit")

API_KEY = os.environ.get("API_KEY", "nonaxis-demo-key-change-me")
AUDIT_PATH = os.environ.get("AUDIT_PATH", "/data/audit.jsonl")


class AuditEntry(BaseModel):
    request_id: str
    timestamp: str
    action_type: str
    target: str = ""
    agent_id: str = "unknown"
    tier: int = 0
    decision: str
    reasoning: str = ""
    ciso_risk_score: float = 0.0


class ChainedEntry(BaseModel):
    sequence: int
    entry: Dict[str, Any]
    previous_hash: str
    entry_hash: str


def verify_api_key(x_api_key: str = Header(None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


# In-memory chain
MAX_CHAIN_SIZE = 10000
audit_chain: List[ChainedEntry] = []
last_hash = "genesis"


def compute_hash(data: str) -> str:
    """Compute SHA-256 hash of data."""
    return hashlib.sha256(data.encode()).hexdigest()


def append_to_chain(entry: Dict[str, Any]) -> ChainedEntry:
    """Append entry to the hash chain."""
    global last_hash
    
    sequence = len(audit_chain)
    entry_json = json.dumps(entry, sort_keys=True)
    entry_hash = compute_hash(f"{last_hash}|{entry_json}")
    
    chained = ChainedEntry(
        sequence=sequence,
        entry=entry,
        previous_hash=last_hash,
        entry_hash=entry_hash
    )
    
    audit_chain.insert(0, chained)  # Most recent first
    if len(audit_chain) > MAX_CHAIN_SIZE:
        audit_chain.pop()
    last_hash = entry_hash
    
    # Persist to file
    try:
        path = Path(AUDIT_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a") as f:
            f.write(json.dumps(chained.model_dump()) + "\n")
    except Exception as e:
        logger.warning(f"Failed to persist audit entry: {e}")
    
    return chained


def verify_chain() -> tuple[bool, Optional[str]]:
    """Verify the integrity of the audit chain."""
    if not audit_chain:
        return True, None
    
    # Chain is stored most-recent-first, so verify in reverse
    entries = list(reversed(audit_chain))
    
    expected_prev = "genesis"
    for entry in entries:
        if entry.previous_hash != expected_prev:
            return False, f"Chain broken at sequence {entry.sequence}"
        
        entry_json = json.dumps(entry.entry, sort_keys=True)
        computed = compute_hash(f"{entry.previous_hash}|{entry_json}")
        
        if computed != entry.entry_hash:
            return False, f"Hash mismatch at sequence {entry.sequence}"
        
        expected_prev = entry.entry_hash
    
    return True, None


app = FastAPI(
    title="Nonaxis Audit Service",
    description="Tamper-evident audit logging for AI governance",
    version="1.0.0"
)


@app.get("/health")
async def health():
    valid, error = verify_chain()
    return {
        "status": "healthy" if valid else "degraded",
        "service": "audit",
        "chain_length": len(audit_chain),
        "chain_valid": valid,
        "chain_error": error
    }


@app.post("/log")
async def log_entry(entry: AuditEntry, x_api_key: str = Header(None)):
    """Log a new audit entry."""
    verify_api_key(x_api_key)
    
    chained = append_to_chain(entry.model_dump())
    
    logger.info(f"Logged: {entry.action_type} -> {entry.decision} (seq={chained.sequence})")
    
    return {
        "logged": True,
        "sequence": chained.sequence,
        "entry_hash": chained.entry_hash
    }


@app.get("/chain")
async def get_chain(limit: int = 50, x_api_key: str = Header(None)):
    """Get recent audit entries with chain hashes."""
    verify_api_key(x_api_key)
    
    return {
        "chain_length": len(audit_chain),
        "entries": [e.model_dump() for e in audit_chain[:limit]]
    }


@app.get("/entries")
async def get_entries(
    limit: int = 50,
    decision: Optional[str] = None,
    agent_id: Optional[str] = None,
    x_api_key: str = Header(None)
):
    """Get audit entries with optional filters."""
    verify_api_key(x_api_key)
    
    entries = [e.entry for e in audit_chain]
    
    if decision:
        entries = [e for e in entries if e.get("decision", "").lower() == decision.lower()]
    
    if agent_id:
        entries = [e for e in entries if e.get("agent_id") == agent_id]
    
    return {"entries": entries[:limit]}


@app.get("/verify")
async def verify(x_api_key: str = Header(None)):
    """Verify the integrity of the audit chain."""
    verify_api_key(x_api_key)
    
    valid, error = verify_chain()
    
    return {
        "valid": valid,
        "error": error,
        "chain_length": len(audit_chain),
        "genesis_hash": "genesis",
        "latest_hash": last_hash
    }


@app.get("/stats")
async def stats(x_api_key: str = Header(None)):
    """Get audit statistics."""
    verify_api_key(x_api_key)
    
    entries = [e.entry for e in audit_chain]
    
    decisions = {}
    action_types = {}
    agents = {}
    
    for e in entries:
        d = e.get("decision", "unknown")
        decisions[d] = decisions.get(d, 0) + 1
        
        a = e.get("action_type", "unknown")
        action_types[a] = action_types.get(a, 0) + 1
        
        ag = e.get("agent_id", "unknown")
        agents[ag] = agents.get(ag, 0) + 1
    
    return {
        "total_entries": len(entries),
        "decisions": decisions,
        "action_types": action_types,
        "agents": agents
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8603)
