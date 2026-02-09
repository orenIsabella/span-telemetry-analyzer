# Span Telemetry Analyzer

This project analyzes eBPF span telemetry to discover system structure, sensitive data flows, and operational risk — and turns that into something actionable.

The goal isn’t just to list services, but to understand where data flows, what kind of data it is, and which parts of the system actually matter most from a security and business-impact perspective.

---

## What This Project Does

Given raw span data (`data/ebpf_spans.json`), the system:

- Discovers application items (services, databases, queues, internet)
- Builds a component-level catalog (HTTP endpoints, DB queries, queue topics)
- Detects sensitive data (PII) flowing through components
- Maps service-to-service connections
- Calculates a Business Impact Score per application

All of this is done incrementally while processing spans, without requiring a separate aggregation phase.

---

## High-Level Flow

Raw Spans  
↓  
SpanProcessor  
- App item discovery  
- Component extraction  
- PII detection  
- Connection tracking  
- Impact metrics aggregation  
↓  
In-Memory Database  
↓  
API Layer  
- GetCatalog  
- GetConnections  
- GetBusinessImpact  

---

## App Items

An App Item represents a discoverable entity in the system:

- SERVICE  
- DATABASE  
- QUEUE  
- INTERNET  

They are inferred automatically from `ebpf.source` and `ebpf.destination`, with special handling based on span type.

The `internet` app item is handled explicitly so exposure can be measured directly.

---

## Components (and why some are skipped)

Components represent *how* an app item is used:

- ENDPOINT — HTTP paths (e.g. `POST /checkout`)
- QUERY — database queries
- QUEUE — messaging topics

Components are created only when a stable identifier exists (path, query, or topic).

If the identifying field is empty, the component is intentionally skipped.

### Why this guard exists

- Prevents unstable or duplicate component IDs  
- Avoids polluting the catalog with meaningless components  
- Prevents inflating PII and business impact scores  

This is especially important for noisy or partially populated eBPF spans.

---

## PII Detection

PII is detected directly from span payloads using a conservative and explainable approach.

### Supported PII Types

- EMAIL  
- PHONE  
- CREDIT_CARD  
- PASSWORD  
- AUTH_TOKEN  

### Detection approach

- Emails & phones → regex-based
- Credit cards → regex + Luhn validation
- Passwords & tokens → detected by semantic keys (`password`, `access_token`, `jwt`, etc.)

PII is tracked at the component level, not the service level.

---

## Business Impact Score

Each app item receives a score between 0–100, designed to help prioritize security and operational attention.

### Inputs

- **PII Score (40%)**: unique PII types × 15 (capped at 100)
- **Traffic Score (30%)**: incoming_spans / total_spans × 100
- **Exposure Score (30%)**: 100 if reachable from internet, else 0

### Risk Levels

- 70–100 → CRITICAL  
- 50–69 → HIGH  
- 25–49 → MEDIUM  
- 0–24 → LOW  

---

## Code Quality & Tooling

- Unit tests for core processing
- Deterministic ordering for stable results
- Static analysis, formatting, and security checks enforced using Trunk

All checks pass with:

```
trunk check --all
```

---

## Running the Project

```
go test ./...
```

(Optional)

```
trunk check --all
```

---

## Final Notes

This implementation prioritizes clarity, correctness, and realistic trade-offs.  
It is designed to be easily extended while already providing meaningful insights.
