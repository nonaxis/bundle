# Nonaxis - AI Agent Governance

**Every action your AI agent takes is approved, logged, and auditable.**  
**If it wasn't approved, it didn't happen.**

---

## What Is This?

Nonaxis is a governance layer for AI agents. It sits between your AI and the actions it wants to take:

1. **Agent wants to do something** → "I want to read this file"
2. **Classify** → How risky is this? (Tier 0-3)
3. **CISO Analysis** → Any security red flags?
4. **Arbiter Decision** → Policy says: approve, deny, or escalate to human
5. **Signed Token** → If approved, agent gets a cryptographic authorization
6. **Audit** → Everything logged to tamper-evident chain

**No token = no action.** The agent can't skip the process.

---

## Quick Start (5 minutes)

### Prerequisites
- Docker and Docker Compose installed
- Ports 8080, 8600-8603 available

### 1. Start the Stack

```bash
# Start all services
docker compose up -d

# Include the demo agent (generates sample traffic)
docker compose --profile demo up -d
```

### 2. Open the Dashboard

Go to **http://localhost:8080**

You'll see:
- Live status of all governance services
- Approve/deny/escalate decisions in real-time
- Full audit trail

### 3. Watch the Demo

The demo agent simulates various AI actions:
- File reads (low risk → approved)
- SSH key access (sensitive → escalated)
- Delete operations (destructive → denied)
- Network uploads (external → escalated)

Check the logs:
```bash
docker compose logs -f demo-agent
```

---

## Architecture

```
┌─────────────────┐
│    AI Agent     │
└────────┬────────┘
         │
         ▼
┌─────────────────┐     ┌─────────────┐
│  Governance Bus │────▶│    CISO     │  Security Analysis
│    (port 8600)  │     │ (port 8601) │
└────────┬────────┘     └─────────────┘
         │
         ▼
┌─────────────────┐     ┌─────────────┐
│     Arbiter     │────▶│    Audit    │  Tamper-evident Log
│   (port 8602)   │     │ (port 8603) │
└─────────────────┘     └─────────────┘
```

**Governance Bus** - Central API. All actions route through here.  
**CISO** - Analyzes actions for security risks. Flags concerns.  
**Arbiter** - Policy engine. Checks rules, issues decisions.  
**Audit** - Hash-chained log. Every decision is recorded.

---

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `NONAXIS_API_KEY` | `nonaxis-demo-key-change-me` | API key for service auth |
| `NONAXIS_SIGNING_KEY` | `nonaxis-demo-signing-key-change-me` | HMAC signing key for execution tokens |

Create a `.env` file to override:
```bash
echo "NONAXIS_API_KEY=your-secure-key-here" > .env
echo "NONAXIS_SIGNING_KEY=your-signing-key-here" >> .env
```

### Policy Rules

Edit `config/policy_rules.yaml` to customize what gets approved/denied.

Example rule:
```yaml
rules:
  - id: deny_destructive_writes
    name: "Block destructive writes on sensitive resources"
    conditions:
      action_type: [file_delete, file_write]
      tier: [2, 3]
    decision: deny
    reasoning: "Destructive operations on sensitive resources denied by policy"
```

Restart arbiter after changes:
```bash
docker compose restart arbiter
```

---

## API Examples

### Classify an Action
```bash
curl -X POST http://localhost:8600/governance/classify \
  -H "Content-Type: application/json" \
  -H "X-API-Key: nonaxis-demo-key-change-me" \
  -d '{"action_type": "file_read", "target": "/var/log/app.log"}'
```

### Submit for Governance
```bash
curl -X POST http://localhost:8600/governance/submit \
  -H "Content-Type: application/json" \
  -H "X-API-Key: nonaxis-demo-key-change-me" \
  -d '{
    "action_type": "file_read",
    "target": "/var/log/app.log",
    "content_preview": "Read application logs for debugging",
    "agent_id": "support-bot"
  }'
```

### Check Audit Log
```bash
curl http://localhost:8600/governance/audit?limit=10 \
  -H "X-API-Key: nonaxis-demo-key-change-me"
```

### Verify Audit Chain Integrity
```bash
curl http://localhost:8603/verify \
  -H "X-API-Key: nonaxis-demo-key-change-me"
```

---

## Compliance Mapping

Nonaxis maps to common compliance frameworks:

| Framework | Control | Nonaxis Component |
|-----------|---------|---------------|
| **SOC 2** CC6.1 | Logical access controls | Arbiter policy engine |
| **SOC 2** CC6.3 | Access removal | Token expiration |
| **SOC 2** CC7.1 | Change detection | Audit chain |
| **ISO 27001** A.9.4.1 | Access restriction | Tiered classification |
| **ISO 27001** A.12.4.1 | Event logging | Audit service |

Full compliance documentation coming in a future release.

---

## Stopping & Cleanup

```bash
# Stop all services
docker compose down

# Stop and remove data
docker compose down -v
```

---

## Production Deployment

This bundle is for demo/evaluation. For production:

1. **Change all keys** - API keys, signing keys
2. **Enable TLS** - Put behind a reverse proxy with HTTPS
3. **External database** - Replace in-memory stores
4. **Monitoring** - Add health checks, alerting
5. **Backup audit logs** - The audit chain is your evidence

Full production guide: Contact us for enterprise deployment.

---

## Support

- Spec: https://github.com/nonaxis/protocol-spec
- Issues: https://github.com/nonaxis/bundle/issues

---

## License

Apache 2.0 — See LICENSE

---

*Built for the enterprises that can't afford "move fast and break things" with AI.*
