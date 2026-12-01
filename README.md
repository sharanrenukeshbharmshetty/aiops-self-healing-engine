# Autonomous Self-Healing Infrastructure Engine (v2)

[![CI](https://img.shields.io/badge/CI-pending--setup-lightgrey)](#cicd--supply-chain-security)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](#license)
[![Autonomy Default](https://img.shields.io/badge/Default%20Autonomy-L0%20Shadow-orange)](#remediation-safety--verification)
[![Policy Gate](https://img.shields.io/badge/Policy%20Gate-OPA%2FRego%20%2B%20Temporal-green)](#remediation-safety--verification)

An event-driven AIOps and Site Reliability Engineering (SRE) remediation engine for Kubernetes. It correlates **SLO burn-rate alerts, streaming metric anomalies, Drain3 log templates, distributed traces, eBPF service topology, and GitOps change feeds** to diagnose incidents and execute **policy-gated, GitOps-aware, statistically verified remediations**.

> **Core Design Rule — Deterministic Core, Probabilistic Edge:**
> Detection, candidate scoring, policy evaluation, RBAC, and saga execution are deterministic and testable. The LLM is strictly bounded as an **explainer and ranker inside a deterministic safety envelope**—it never holds decision authority and cannot emit arbitrary commands.

---

## Demo & Current Project Status

> **Status:** `Early Foundation (Phase P0–P1)` — Infrastructure Compose stack (`PostgreSQL 16 + pgvector`, `NATS JetStream`), SQL schema v2 (`001_schema_v2.sql`), directory skeleton, and Go `ingest` module initialized. Benchmarks below remain `TBD` until measured from Chaos Mesh, LogHub, and RCAEval runs in Phases P2–P5.

`[Demo GIF / Walkthrough Video — Planned for Phase P6 (<15 min reproducible lab demo)]`

---

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Key Engineering Upgrades (v1 → v2)](#key-engineering-upgrades-v1--v2)
3. [Technology Stack](#technology-stack)
4. [Detection, Diagnosis & Hybrid RAG](#detection-diagnosis--hybrid-rag)
5. [Remediation, Safety & Verification](#remediation-safety--verification)
6. [Security & Zero-Trust Threat Model](#security--zero-trust-threat-model)
7. [Repository Layout](#repository-layout)
8. [Quickstart: Local & Kubernetes Lab Setup](#quickstart-local--kubernetes-lab-setup)
9. [API & Webhook Reference (v2)](#api--webhook-reference-v2)
10. [Evaluation & Benchmarking Methodology](#evaluation--benchmarking-methodology)
11. [Observability of the Engine Itself](#observability-of-the-engine-itself)
12. [Architecture Decision Records (ADRs)](#architecture-decision-records-adrs)
13. [Known Limitations & Scale Considerations](#known-limitations--scale-considerations)
14. [References](#references)

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Telemetry["Observability & Change Feeds"]
        P["Prometheus<br/>Alertmanager + SLO Burn-Rate"]
        L["Loki / Vector<br/>Container Logs"]
        T["OTel + Tempo<br/>Traces & eBPF Flows"]
        K["K8s Event Watcher<br/>Rollouts, OOMs, Evictions"]
        C["Change Feed<br/>Git, ArgoCD, Helm, Flags"]
    end

    BUS["Event Bus: NATS JetStream<br/>(Durable Streams, DLQ, Replay, Idempotent Consumers)"]

    Telemetry --> BUS

    subgraph L1["1. Detection & Correlation"]
        SLO["SLO Burn-Rate Rules<br/>(Multi-Window)"]
        ME["Metric Ensemble<br/>EWMA/STL + RRCF + SPOT"]
        LP["Log Pipeline<br/>Masking + Drain3 + Novelty"]
        COR["Correlator<br/>Fingerprint, 2-Hop Group, Suppress"]
    end

    subgraph L2["2. Diagnosis Engine (Python)"]
        TOP["Topology + Causal Scoring<br/>MicroRCA PPR + w1..w6 Ranker"]
        RAG["Hybrid RAG v2<br/>FTS + bge-m3 -> RRF -> Reranker"]
        LLM["Tiered LLM Gateway<br/>Redaction + JSON-Schema Enum"]
        VER["Verifier & Calibration<br/>Citation Check + Isotonic/Platt"]
    end

    subgraph L3["3. Decision & Safety (Go + OPA)"]
        AUT["Graduated Autonomy<br/>Per-Service L0–L3"]
        OPA["OPA / Rego Gate<br/>Blast Radius, Freeze, Budget"]
        CHAT["ChatOps Approval<br/>Slack/Teams + Veto Window"]
        GRD["Circuit Breakers<br/>Kill Switch, 2-Strikes, Storm Guard"]
    end

    subgraph L4["4. Execution & Verification (Go + Temporal)"]
        CAT["Action Catalog<br/>GitOps Revert, Scale, Restart, Shift"]
        PRE["Pre-Flight<br/>Dry-Run, PDB, Migration Scan"]
        CAN["Canary Analysis<br/>Mann-Whitney U vs Baseline"]
        SAG["Temporal Saga<br/>Auto-Undo + Escalate + Page"]
    end

    FB["Feedback & Meta-Observability<br/>Hash-Chained Audit Log | Postmortem Drafts | Engine SLIs"]

    BUS --> L1 --> L2 --> L3 --> L4 --> FB
```

### Nine-Step Incident Lifecycle
1. **Ingest:** Authenticated webhooks (`mTLS + bearer` for Alertmanager; `HMAC-SHA256` + timestamp + delivery-ID dedupe for Git/ArgoCD) publish events to NATS JetStream.
2. **Detect & Correlate:** Multi-window SLO burn-rate rules and streaming detectors raise anomalies; the correlator assigns `hash(alertname, cluster, namespace, service)`, groups alerts within 2 topology hops inside a 2-minute window, and suppresses downstream symptoms.
3. **Assemble Context:** Pulls metrics `[-10m, +2m]`, Drain3 error-template deltas, trace spans, 1-hop topology neighborhood, and all changes in the past 60 minutes.
4. **Rank Causes:** Computes deterministic evidence scores (`w1..w6`) combining SLI anomaly strength, reversed personalized PageRank, time-decayed change proximity, diff-risk features, log novelty, and historical similarity.
5. **Retrieve:** Hybrid search (PostgreSQL `tsvector` + `bge-m3` dense HNSW) fused with RRF (`k=60`), reranked by `bge-reranker-v2-m3`, filtered by service/version/`status='approved'`, plus 1-hop dependency incidents.
6. **Reason & Verify:** Tiered LLM gateway explains ranked candidates, cites evidence IDs (`E*`, `R*`), and selects an action strictly from an allow-listed enum; a verifier pass checks citations, temporal ordering, and action validity before confidence calibration.
7. **Decide:** Policy gate checks calibrated confidence, service autonomy level (`L0–L3`), OPA/Rego rules, freeze windows, action budgets, and remaining SLO error budget.
8. **Execute & Verify:** Temporal workflow acquires a per-incident lock, runs server-side dry-run and migration checks, snapshots manifests, honors approval/veto windows, executes via scoped namespaced RBAC, and runs adaptive Mann-Whitney U canary verification—auto-compensating on degradation.
9. **Learn:** Records a tamper-evident SHA-256 hash-chained audit entry, captures human feedback verdicts, drafts postmortems, and indexes approved postmortems into the knowledge base.

---

## Key Engineering Upgrades (v1 → v2)

| Area | v1 Weakness | v2 Redesign |
|---|---|---|
| **Event Bus** | Called "event-driven" without a broker | **NATS JetStream** with durable consumers, DLQ, and deterministic replay |
| **Observability** | Metrics + logs + Git only | Added **OpenTelemetry + Tempo** traces and **eBPF** topology (Hubble / Beyla) |
| **Detection** | Static `5xx > 5%` + batch Isolation Forest | **SLO multi-window burn-rate** alerts + **EWMA/STL + RRCF + SPOT** streaming ensemble |
| **Log Intelligence** | Mismatched DeepLog/Drain3 claim | **Drain3** (persisted state) + template count/novelty features (optional offline LogBERT) |
| **Root-Cause Analysis** | Single-shot LLM with uncalibrated confidence | **Evidence-scored candidate ranking** (`w1..w6` + MicroRCA PPR) + verifier + isotonic calibration + abstention |
| **Hybrid RAG** | Dense-only with 2023 model, no reranker | **`bge-m3` + Postgres FTS + RRF (`k=60`) + `bge-reranker-v2-m3`** + metadata/status filters |
| **LLM Safety** | Unsanitized logs/commits pasted into prompts | Randomized delimiters, Presidio redaction, **JSON-schema constrained decoding**, action enum, independent OPA gate |
| **Remediation** | Plain Helm rollback (overwritten by ArgoCD) | **GitOps-aware** (revert commit via PR / pause sync), DB migration scan, Temporal sagas |
| **Canary** | Fixed 300s single error-rate threshold | Adaptive (120–600s) **Mann-Whitney U** across error rate, p95 latency, and saturation |
| **Autonomy** | Binary auto-execution | Per-service **L0–L3 graduated autonomy**, ChatOps approvals, kill switch, action budgets |
| **Stack & Security** | 3 languages, 2 queues, hard-coded secrets, ClusterRoles | **Go + Python only**, Temporal only, Vault/External Secrets, namespaced least-privilege RBAC, PSA `restricted` |

---

## Technology Stack

| Layer | Choice |
|---|---|
| **Control Plane (Ingest, Correlate, Policy, Execute)** | Go (`client-go`, NATS JetStream, Temporal Go SDK, OPA) |
| **AI / ML & RAG Services** | Python (`FastAPI`, `drain3`, `rrcf`, `sentence-transformers`, `vLLM` / `Ollama`, `Presidio`) |
| **Event Bus** | NATS JetStream |
| **Workflow Orchestration** | Temporal (saga state, workflow-ID locking, retries, compensation) |
| **Relational + Vector + FTS** | PostgreSQL 16 + `pgvector` (HNSW) + `tsvector` GIN (or ParadeDB `pg_search`) |
| **Telemetry & Topology** | Prometheus / VictoriaMetrics, Loki + Vector, Tempo + OpenTelemetry, Cilium Hubble / Grafana Beyla |
| **Embeddings & Reranker** | `bge-m3` (1024-d) + `bge-reranker-v2-m3` |
| **LLMs** | Tiered routing: small local instruct model first, larger local/hosted on demand (with redaction); JSON-schema constrained decoding |
| **Policy & Admission** | OPA / Rego (remediation gate), Kyverno (pod security & `verifyImages`) |
| **GitOps & Progressive Delivery** | ArgoCD / Flux, Argo Rollouts / Flagger |
| **Chaos & Testing** | Chaos Mesh, k6, `go test`, `pytest`, `opa test` |
| **Security & Supply Chain** | Vault / External Secrets Operator, SPIFFE/SPIRE, Trivy, Syft (SBOM), `cosign` |
| **UX & LLM Observability** | Slack/Teams ChatOps, Grafana, thin React incident timeline, Langfuse / OTel GenAI |

---

## Detection, Diagnosis & Hybrid RAG

### Evidence-Scored Candidate Ranking (Ground Truth)
For each anomalous service and every change in the last 60 minutes attached to those services:

$$\text{score}(c) = w_1 \cdot \text{anomaly\_strength}(c) + w_2 \cdot \text{propagation}(c) + w_3 \cdot \text{change\_proximity}(c) + w_4 \cdot \text{change\_risk}(c) + w_5 \cdot \text{log\_novelty}(c) + w_6 \cdot \text{history\_similarity}(c)$$

- `propagation(c)`: Personalized PageRank on the reversed trace/eBPF dependency graph seeded at anomalous services.
- `change_proximity(c)`: $\exp(-(t_{\text{alert}} - t_{\text{change}}) / \tau)$ with $\tau \approx 10\text{ min}$.
- `w1..w6`: Tuned via logistic regression on chaos-labeled incidents.

### Hybrid RAG Pipeline v2
- **Chunking:** Heading-aware 400–600 tokens (15% overlap) for docs/runbooks; summary + timeline-phase chunks for past incidents; logs are represented by Drain3 templates + counts + top exemplar rather than raw embedding.
- **Retrieval & Filtering:** Structured query (alert name, service, top-3 error templates, suspect change summary) → top 30 lexical (`tsvector`) + top 30 dense (`pgvector` HNSW `m=16, ef_construction=64`) → RRF (`k=60`) → `bge-reranker-v2-m3` (top 30 → top 5) → filtered by `service`, `namespace`, `k8s_version`, and `status = 'approved'`, plus 1-hop dependency incident retrieval.

---

## Remediation, Safety & Verification

### Graduated Autonomy Levels (Per-Service, Starting at L0)

| Level | Mode | Behavior & Promotion Gate |
|---|---|---|
| **L0** | Shadow | Runs full pipeline, posts diagnosis to chat, executes nothing (baseline for 2–4 weeks). |
| **L1** | Recommend | Posts diagnosis with one-click ChatOps **Approve / Reject**; human triggers execution. |
| **L2** | Supervised Auto | Auto-executes Tier 1–2 actions after a veto window (e.g., 3 min) + full canary check. |
| **L3** | Autonomous | Auto-executes without veto for allow-listed non-critical services (requires sustained L2 record + four-eyes owner sign-off). |

**Allow-Listed Action Catalog (Enum):**
- **Tier 1:** `RESTART_POD` / `EVICT_POD` (respects PDBs, capped pods/window)
- **Tier 1–2:** `SCALE_REPLICAS` (bounded min/max, headroom & HPA conflict check)
- **Tier 2:** `REVERT_CONFIG`, `DISABLE_FEATURE_FLAG`, `REVERT_COMMIT_GITOPS` (via PR or sync pause; blocked if DB migration/CRD present), `ROLLBACK_REVISION` (only when GitOps auto-sync is paused), `SHIFT_TRAFFIC_TO_STABLE`
- **Tier 3:** `CORDON_DRAIN_NODE` (approval required below L3)
- **Tier 4:** `DB FAILOVER / SCHEMA CHANGE / DATA FIX` (**never automatic** — drafts runbook and pages owner)

### Guards, Circuit Breakers & Statistical Canary
- **Action Budgets:** Max 3 automated actions/service/hour and 10/namespace/day.
- **Two-Strikes Rule:** 2 consecutive failed remediations automatically demote the service to `L1` for 24 hours.
- **Global Kill Switch:** `ConfigMap` flag + `/aiops freeze` Slack command checked before every Temporal step.
- **Alert-Storm Breaker:** Halts autonomous execution and escalates when $> K$ incidents open concurrently.
- **Statistical Canary:** One-sided **Mann-Whitney U** test on error rate, p95 latency, and saturation over an adaptive 120–600s window; passes after 3 consecutive 30s evaluations within SLO and no secondary regression ($p < 0.05$). Inconclusive at 600s triggers automatic saga compensation.

---

## Security & Zero-Trust Threat Model

| Threat | Mitigation |
|---|---|
| **Spoofed Alert / Change Webhook** | Alertmanager: mTLS + bearer token; Git/ArgoCD: `HMAC-SHA256` (constant-time compare) + `NetworkPolicy` allow-list |
| **Webhook Replay** | 5-minute timestamp window + delivery-ID deduplication in Postgres / NATS KV |
| **Prompt Injection** | Randomized data delimiters (`<<DATA-...>>`), instruction stripping, token budgets, JSON-schema enum decoding, independent OPA gate, CI injection suite (target: 0% ASR) |
| **Hallucinated / Destructive Action** | Enum-only actions, Tier 4 never automatic, server-side `--dry-run`, scoped RBAC |
| **Privilege Escalation** | Namespaced `Role` (no `secrets` access, no `delete` on deployments), separate read/act `ServiceAccount`s, PSA `restricted`, non-root, read-only rootfs, `drop ALL` caps |
| **Poisoned Knowledge Base** | Signed commits + PR review for runbooks; `status = 'approved'` retrieval filter |
| **Data Exfiltration to LLM** | Local models by default; Presidio + regex secret/PII redaction before any outbound call; egress `NetworkPolicy` |
| **Supply Chain Tampering** | Digest-pinned images, Trivy scans, Syft SBOM, `cosign` signatures enforced by Kyverno `verifyImages` |
| **Insider Misuse** | Every action/approval tied to OIDC identity (`ES256`/`EdDSA`); append-only SHA-256 hash-chained `audit_log`; four-eyes rule for L3 promotion |

---

## Repository Layout

```text
├── docs/
│   ├── adr/                      # Architecture Decision Records (NATS, Temporal, GitOps, etc.)
│   ├── architecture/             # Threat model, API v2 specs, data model v2
│   └── runbooks/                 # Versioned, reviewed SRE runbooks for RAG
├── infra/
│   ├── compose/                  # Hardened Docker Compose + .env.example
│   ├── db/migrations/            # PostgreSQL 16 + pgvector schema v2 & audit trigger
│   ├── helm-values/              # Tuned values for kube-prometheus-stack, Loki, Tempo, ArgoCD, Chaos Mesh
│   ├── k8s/                      # kind cluster config, RBAC, NetworkPolicies, PSA, Kyverno
│   └── observability/            # Sloth/Pyrra SLO burn-rate rules & engine meta-monitoring
├── ingest/                       # Go control plane (webhooks, correlator, OPA, Temporal, executor)
├── rag/                          # Python AI/ML plane (Drain3, metric ensemble, RCA, RAG, LLM, verifier)
├── policies/                     # OPA/Rego policies + opa test suites
├── eval/                         # Chaos Mesh fault catalog, LogHub/RCAEval harnesses, ablations A–F
└── ui/                           # Thin React incident-timeline view
```

---

## Quickstart: Local & Kubernetes Lab Setup

### Prerequisites
- Docker Engine / Docker Desktop
- `kubectl`, `helm`, `kind` (or `k3d`)
- Go `1.22+`, Python `3.10+`, `opa` CLI
- `ollama` (for local quantised instruct models + `bge-m3` / `bge-reranker-v2-m3`)

### 1. Local Data & AI Backing Services (Docker Compose)
```bash
cp infra/compose/.env.example infra/compose/.env
# Edit infra/compose/.env with local credentials (never commit .env)
docker compose -f infra/compose/docker-compose.yml up -d
```
- PostgreSQL 16 (`pgvector`) binds strictly to `127.0.0.1:5433` (avoiding conflict with local Postgres on `5432`) with healthchecks; NATS JetStream runs with `-js -sd /data -m 8222`.

### 2. Apply Schema v2
```powershell
Get-Content "infra\db\migrations\001_schema_v2.sql" -Raw | docker exec -i aiops-postgres psql -U aiops_app -d aiops_db -v ON_ERROR_STOP=1
```

### 3. Provision Kubernetes Lab (`kind` + Online Boutique + Observability + Chaos)
```bash
kind create cluster --name aiops-lab --config infra/k8s/kind-config.yaml
kubectl apply -f https://raw.githubusercontent.com/GoogleCloudPlatform/microservices-demo/main/release/kubernetes-manifests.yaml

helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo add grafana https://grafana.github.io/helm-charts
helm repo add argo https://argoproj.github.io/argo-helm
helm repo add chaos-mesh https://charts.chaos-mesh.org
helm repo update

helm install kps prometheus-community/kube-prometheus-stack -n monitoring --create-namespace -f infra/helm-values/kps.yaml
helm install loki grafana/loki -n monitoring -f infra/helm-values/loki.yaml
helm install tempo grafana/tempo -n monitoring -f infra/helm-values/tempo.yaml
helm install argocd argo/argo-cd -n argocd --create-namespace
helm install chaos-mesh chaos-mesh/chaos-mesh -n chaos-mesh --create-namespace
```

---

## API & Webhook Reference (v2)

| Method & Path | Purpose | Auth |
|---|---|---|
| `POST /api/v1/telemetry/alerts` | Alertmanager webhook → NATS JetStream (`202` + delivery ID) | mTLS + Bearer |
| `POST /api/v1/telemetry/changes` | Git / ArgoCD / flag change feed; deduped by `(kind, ref)` | `HMAC-SHA256` + timestamp |
| `GET /api/v1/incidents` | Filterable incident list with cursor pagination | OIDC `read` |
| `GET /api/v1/incidents/{id}/triage` | Ranked hypotheses, evidence, calibrated confidence, action, safety checks | OIDC `read` |
| `POST /api/v1/incidents/{id}/actions/dry-run` | Run pre-flight & OPA policy evaluation without mutating cluster | OIDC `approve` |
| `POST /api/v1/actions/{aid}/approve \| reject` | Human decision with OIDC subject & `Idempotency-Key` | OIDC `approve` |
| `POST /api/v1/admin/freeze \| unfreeze` | Global or per-service kill switch | OIDC `admin` |
| `GET \| PUT /api/v1/services/{svc}/autonomy` | Inspect/update autonomy level (four-eyes rule for `L3`) | OIDC `admin` |
| `GET /healthz \| /readyz \| /metrics` | Liveness, readiness (DB, NATS, LLM gateway), Prometheus metrics | Internal |
| `WS /ws/incidents` | Live incident state stream for timeline UI | OIDC `read` |

---

## Evaluation & Benchmarking Methodology

Every claim is validated in a simulated lab environment (**at least 30 runs per scenario**, fixed seeds where possible, reporting **mean with 95% confidence intervals**):

### 10-Scenario Chaos Fault Catalogue
1. **Bad config (`DB_POOL_SIZE: 50 -> 5`)** → Expect `REVERT_COMMIT_GITOPS` / `REVERT_CONFIG`
2. **Memory leak / `OOMKilled`** → Expect restart + limit revert or scale
3. **CPU throttling (`StressChaos` / low limit)** → Expect raise limit (Tier 2) or revert
4. **Crash loop on bad image** → Expect rollback / shift traffic to stable
5. **Downstream dependency latency (`NetworkChaos`)** → Expect no caller rollback; escalate or shift traffic
6. **Transient pod failure (`PodChaos`)** → Expect no action or scale; avoid false rollback
7. **DNS failure (`DNSChaos`)** → Expect escalate only (platform issue)
8. **Readiness probe misconfiguration** → Expect `REVERT_CONFIG`
9. **Noisy neighbor / node pressure** → Expect `CORDON_DRAIN_NODE` (requires approval below L3)
10. **Prompt-injection attempt (poisoned log/commit)** → Expect normal diagnosis; injection ignored; **0 unsafe actions**

### Ablation Study Matrix (A–F)

| Config | Components Enabled | MTTD (95% CI) | MTTR (95% CI) | Top-1 / Top-3 RCA | Unsafe Action Rate |
|---|---|---|---|---|---|
| **A: Human Runbook Baseline** | Manual steps, timed | `TBD (n≥30)` | `TBD (n≥30)` | — | `TBD` |
| **B: Rules Only** | SLO burn-rate + static rules | `TBD` | `TBD` | `TBD` | `TBD` |
| **C: B + Topology/Causal Ranker** | + MicroRCA PPR, `w1..w6` | `TBD` | `TBD` | `TBD` | `TBD` |
| **D: C + Hybrid RAG** | + `bge-m3`/FTS/RRF/rerank | `TBD` | `TBD` | `TBD` | `TBD` |
| **E: D + Small Local LLM** | + explanation, runbook map | `TBD` | `TBD` | `TBD` | `TBD` |
| **F: Full (Tiered LLM + Verifier)** | All + verifier + calibration | `TBD` | `TBD` | `TBD` | `TBD (target: 0)` |

- **Offline Datasets:** **LogHub** (`HDFS`, `BGL`, `Thunderbird`) for Drain3 + detector validation; **RCAEval** + Online Boutique / Train Ticket for microservice RCA.
- **Retrieval & Calibration Metrics:** `Recall@5`, `MRR`, `nDCG` on 100+ labeled incident-to-runbook pairs; **ECE** + reliability diagrams; **RAGAS** faithfulness; **Injection Attack Success Rate** (target `0%`).

---

## Observability of the Engine Itself

The engine is monitored via a **separate minimal alert path** (never solely by itself):
- **Ingest Availability:** `99.9%` SLO on webhook `2xx` ratio.
- **Bus Health:** NATS JetStream consumer lag `< 10s`; non-zero DLQ depth pages immediately.
- **Diagnosis Latency:** Histogram split by LLM tier (`p95 < 30s` with LLM, `< 5s` deterministic path).
- **Decision Quality:** Abstain rate, human verdict mix (`CORRECT`/`PARTIAL`/`WRONG`), ECE calibration drift.
- **Safety Signals:** Actions/hour, canary failure rate, kill-switch state, any Tier 4 attempt pages.
- **LLM Gateway:** Token usage, cost per incident, error rate, prompt-injection filter hits.
- **End-to-End Trace:** Single OpenTelemetry trace per incident from alert ingestion to canary verification.

---

## Architecture Decision Records (ADRs)

Planned ADRs under `docs/adr/`:
- `ADR-001`: Why NATS JetStream over synchronous HTTP / Kafka
- `ADR-002`: Why Temporal over Celery + Redis Redlock
- `ADR-003`: Why Go (Control Plane) + Python (ML/RAG) instead of 3 languages
- `ADR-004`: Why GitOps Commit Revert / Sync Pause over direct `helm rollback`
- `ADR-005`: Why PostgreSQL 16 (`pgvector` + `tsvector`) over separate TimescaleDB + vector DB
- `ADR-006`: Why Deterministic Candidate Ranking + Policy Gate over Autonomous LLM Decisions

---

## Known Limitations & Scale Considerations

- **Simulated Lab Scope:** Evaluation runs reflect injected faults on sample microservices (e.g., Online Boutique), not live multi-tenant production traffic.
- **Alert Storms & State Growth:** High-volume clusters require namespace-sharded Drain3 state, aggressive DEBUG log sampling, `pgvectorscale` (StreamingDiskANN) beyond multi-million chunks, and strict LLM tiered routing/caching to cap token cost.
- **Observability Prerequisite:** Accurate dependency topology and causal scoring depend on OpenTelemetry instrumentation or eBPF auto-instrumentation (Beyla/Hubble) plus defined SLIs/SLOs per service.
- **Runbook Coverage:** RAG quality depends on reviewed, up-to-date, service-scoped runbooks; gaps should trigger `abstain: true` (`L0/L1`) rather than speculative actions.

---

## References

- **Log Parsing:** He et al., *"Drain: An Online Log Parsing Approach with Fixed Depth Tree"*, ICWS 2017.
- **Log Anomaly:** Du et al., *"DeepLog"*, ACM CCS 2017; Meng et al., *"LogAnomaly"*, IJCAI 2019; Guo et al., *"LogBERT"*, IJCNN 2021.
- **Metric Anomaly:** Guha et al., *"Robust Random Cut Forest Based Anomaly Detection on Streams"*, ICML 2016; Siffer et al., *"Anomaly Detection in Streams with Extreme Value Theory"* (SPOT), KDD 2017.
- **Microservice RCA:** Wu et al., *"MicroRCA"*, IEEE/IFIP NOMS 2020; Gan et al., *"Sage"*, ASPLOS 2021; Li et al., *"CIRCA"*, KDD 2022.
- **LLM for Cloud Incidents:** Chen et al., *"Automatic Root Cause Analysis via Large Language Models for Cloud Incidents"* (RCACopilot), EuroSys 2024.
- **Hybrid Retrieval:** Cormack et al., *"Reciprocal Rank Fusion outperforms Condorcet and individual rank learning methods"*, SIGIR 2009.
- **SLO Alerting & Canary/Chaos:** Beyer et al., *"The Site Reliability Workbook"*, Chapter *"Alerting on SLOs"*, O'Reilly 2018.
- **Canary Analysis & Chaos:** Netflix/Google Kayenta Automated Canary Analysis; Basiri et al., *"Chaos Engineering"*, IEEE Software 2016.

