# 0trust-lab-secops-soar

**Lab 6 — Live SecOps Detection & Automated SOAR** for [`c2pig/0trust.dev`](https://0trust.dev) (`/secops-soar`, Archetype B).

Real-time attack telemetry ingestion, live Sigma rule matching, and automated SOAR containment with deterministic MTTD/MTTR timelines.

- **Live Endpoint**: `https://lab.0trust.dev/secops-soar`
- **Local Dev URL**: `http://localhost:5181/secops-soar/`
- **API Prefix**: `/api/secops-soar`
- **Architecture & Diagrams**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Role-Play Seats

- **Tyler Brooks** (`Target Identity · Compromised Session`) — *Workforce Session & Cloud App*
- **Amina Diallo** (`SOC Tier 2 · Detection & SOAR`) — *SIEM Queue & SOAR Playbook Engine*

## Quick Start (Local Development)

The sandbox runs out of the box with in-memory state (`KV_BACKEND=memory`) and no external cloud secrets required:

```bash
npm ci
cp .env.example .env
npm run dev
```

This starts both the Vite frontend (`http://localhost:5181/secops-soar/`) and the local Hono API server (`http://127.0.0.1:8080`, proxied via `/api`).

## Verification & Build

```bash
npm run typecheck
npm test
npm run build
npm run preview   # Preview built SPA on http://localhost:4181/secops-soar/
```

## API Surface

- `/api/secops-soar/ingest`
- `/api/secops-soar/contain`

## Environment Variables

See [`.env.example`](.env.example) for all supported runtime, Firestore/KV, OTLP telemetry, and optional integration variables. Never commit `.env` or real credentials.
