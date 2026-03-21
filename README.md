# SecureAI Code Analyzer

Production-grade, AI-powered Static Application Security Testing (SAST) platform. Full-stack SaaS with real-time vulnerability scanning, 12-stage detection pipeline, exploit-chain detection, CI/CD integration, RBAC, SOC2-ready compliance controls, and a VS Code pixel-agent extension.

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [CLI — secureai](#cli--secureai)
- [Detection Engine — Module Reference](#detection-engine--module-reference)
- [AI Refinement Layer](#ai-refinement-layer)
- [Web Backend — Module Reference](#web-backend--module-reference)
- [Frontend — Module Reference](#frontend--module-reference)
- [VS Code Extension — SecureAI Agent](#vs-code-extension--secureai-agent)
- [Enterprise Repository Ingestion](#enterprise-repository-ingestion)
- [Pipeline Observability and Diagnostics](#pipeline-observability-and-diagnostics)
- [Detection Pipeline Architecture](#detection-pipeline-architecture)
- [Rule Coverage and Intelligence](#rule-coverage-and-intelligence)
- [Exploit-Chain Detection](#exploit-chain-detection)
- [Noise Reduction and Accuracy](#noise-reduction-and-accuracy)
- [Production Hardening](#production-hardening)
- [API Reference](#api-reference)
- [Security Posture](#security-posture)
- [Deployment](#deployment)
- [Testing](#testing)
- [CI/CD Pipeline](#cicd-pipeline)
- [License](#license)

---

## Architecture Overview

```
                    +-------------------+
                    |   Next.js 16      |
                    |   React 19 SPA    |
                    |   Zustand 5       |
                    +--------+----------+
                             |
                       HTTPS / Cookie Auth
                       (httpOnly, Secure, SameSite)
                             |
                    +--------v----------+
                    |    FastAPI         |
                    |  API Gateway       |
                    | (Auth, Rate Limit, |
                    |  CORS, Security    |
                    |  Headers, Abuse    |
                    |  Detection)        |
                    +--------+----------+
                             |
              +--------------+--------------+
              |              |              |
     +--------v---+  +------v------+  +----v--------+
     | Scan API   |  | Compliance  |  | Webhooks    |
     | CI/CD API  |  | GDPR API    |  | (GitHub)    |
     | Usage API  |  | Audit API   |  |             |
     +--------+---+  +------+------+  +----+--------+
              |              |              |
              +--------------+--------------+
                             |
                    +--------v----------+
                    |   Orchestration    |
                    | - SessionManager  |
                    | - ProgressTracker |
                    | - QueueBackend    |
                    | - CleanupService  |
                    | - ScanDiagnostics |
                    +--------+----------+
                             |
              +--------------+--------------+
              |              |              |
     +--------v---+  +------v------+  +----v--------+
     | Enterprise  |  | AI Validate |  | Git Cloner  |
     | Ingestion   |  | Perplexity  |  | ZIP Extract |
     | - PreAnalyze|  | Phi-3/Gemma |  | Diff Detect |
     | - PostFilter|  |             |  |             |
     | - SizeGuard |  +------+------+  | - Shallow   |
     | - MonoRepo  |         |         | - BlobFilter|
     +--------+---+         |         | - LFS Skip  |
              |              |         +----+--------+
              +--------------+--------------+
                             |
              +--------------+--------------+
              |              |              |
     +--------v---+  +------v------+  +----v--------+
     | Rule Engine |  | Rule Exec   |  | Diagnostic  |
     | 1014 Rules  |  | Heatmap &   |  | Logging     |
     | 38 Languages|  | Regex       |  | Stage-level |
     | Enterprise  |  | Profiler    |  | Observabilty|
     +--------+---+  +------+------+  +----+--------+
              |              |              |
              +--------------+--------------+
                             |
              +--------------+--------------+
              |              |              |
     +--------v---+  +------v------+  +----v--------+
     | Rule Intel  |  | Clustering  |  | Exploit     |
     | 7 Capabili- |  | Noise Redu- |  | Chain Detec-|
     | ties + 4    |  | ction + LOC |  | tion (6     |
     | Logic Dtctrs|  | Risk Density|  | Chain Types)|
     +--------+---+  +------+------+  +----+--------+
              |              |              |
              +--------------+--------------+
                             |
              +--------------+--------------+
              |              |              |
     +--------v---+  +------v------+  +----v--------+
     | Dedup +     |  | Confidence  |  | Severity    |
     | Semantic    |  | Auto-Calib- |  | Normaliza-  |
     | Family Merge|  | ration      |  | tion + CVSS |
     +--------+---+  +------+------+  +----+--------+
              |              |              |
              +--------------+--------------+
                             |
                    +--------v----------+
                    |   PostgreSQL      |
                    |   (Supabase)      |
                    +-------------------+
```

### Core Capabilities

- **Multi-language SAST**: 1,014 detection rules across 38 programming languages
- **12-stage analysis pipeline**: Detection → intelligence → clustering → dedup → exploit-chains → severity → risk density
- **AI-powered validation**: LLM-based (Perplexity/Phi-3/Gemma) + local Codex CLI confirmation to eliminate false positives
- **Rule Intelligence**: 7 capabilities + 4 logic detectors (multi-tenant isolation, IDOR, privilege escalation)
- **Exploit-chain detection**: 10 predefined multi-stage attack chains
- **Context-aware detection**: Signal-based analysis (route decorators, DB queries, tenant filters) — 84.6% precision
- **Enterprise ingestion**: 15-stage pipeline for 1GB repos, 50k files, monorepos, ZIP archives
- **CI/CD native**: GitHub webhook integration, PR commenting, diff-aware scanning, baseline tracking
- **SOC2 + GDPR compliance**: Hash-chain audit logging, RBAC, data retention, right-to-erasure
- **VS Code extension**: Pixel-agent animation that visualizes scan lifecycle in real-time

---

## Technology Stack

### Frontend

| Component | Technology | Version |
|-----------|-----------|---------|
| Framework | Next.js (App Router) | 16.1 |
| UI Library | React | 19.2 |
| State Management | Zustand | 5.0 |
| Charts | Recharts | 3.7 |
| Styling | Tailwind CSS | 4.0 |
| Language | TypeScript (strict) | 5.x |
| Icons | Lucide React | 0.575 |

### Backend

| Component | Technology | Version |
|-----------|-----------|---------|
| Framework | FastAPI | 0.115 |
| Runtime | Python | 3.12+ |
| Database | PostgreSQL (Supabase) | 15+ |
| ORM | SQLAlchemy 2.0 (async) | 2.0.35 |
| Auth | JWT (python-jose) | HS256 |
| Encryption | cryptography (Fernet + PBKDF2) | 43.0 |
| Queue | asyncio.PriorityQueue / Redis | — |
| Rate Limiting | SlowAPI | 0.1.9 |
| HTTP Client | httpx (async) | 0.27 |
| Metrics | Custom Prometheus exporter | — |
| AI (CLI) | OpenAI Codex CLI (local subprocess) | — |

### Infrastructure

| Component | Technology |
|-----------|-----------|
| Container | Docker (multi-stage, non-root) |
| Orchestration | Kubernetes + Helm |
| Monitoring | Prometheus + Grafana |
| CI/CD | GitHub Actions |

---

## Project Structure

```
security/
│
├── backend/                              # Python backend
│   ├── app/                              #   FastAPI web application
│   │   ├── main.py                       #     Application factory + lifespan
│   │   ├── api/                          #     Route handlers (8 files)
│   │   │   ├── auth.py                   #       OAuth endpoints (Google, GitHub)
│   │   │   ├── scans.py                  #       Scan CRUD + lifecycle
│   │   │   ├── repos.py                  #       Repository management
│   │   │   ├── cicd.py                   #       CI/CD pipeline management
│   │   │   ├── webhooks.py               #       GitHub webhook receiver
│   │   │   ├── usage.py                  #       Usage & billing metrics
│   │   │   ├── compliance.py             #       SOC2 + GDPR endpoints
│   │   │   ├── metrics.py                #       Prometheus /metrics
│   │   │   └── file_viewer.py            #       Source code viewer for findings
│   │   ├── auth/                         #     Authentication layer (5 files)
│   │   │   ├── jwt_handler.py            #       Token create/decode/revoke
│   │   │   ├── permissions.py            #       RBAC permission system
│   │   │   ├── admin.py                  #       Admin-only operations
│   │   │   ├── oauth_google.py           #       Google OAuth flow
│   │   │   └── oauth_github.py           #       GitHub OAuth flow
│   │   ├── core/                         #     Core infrastructure (4 files)
│   │   │   ├── config.py                 #       Pydantic BaseSettings (80+ fields)
│   │   │   ├── security.py               #       Fernet encryption helpers
│   │   │   ├── kms.py                    #       KMS key management abstraction
│   │   │   └── logging.py               #       Structured logging (structlog)
│   │   ├── middleware/                   #     Security middleware stack (9 files)
│   │   │   ├── rate_limiter.py           #       SlowAPI rate limiting
│   │   │   ├── tier_limits.py            #       Per-tier resource enforcement
│   │   │   ├── security_headers.py       #       CSP, X-Frame-Options, HSTS
│   │   │   ├── request_size_limit.py     #       Max request body size
│   │   │   ├── tenant_context.py         #       Multi-tenant context injection
│   │   │   ├── abuse_detector.py         #       Abuse pattern detection
│   │   │   ├── quota.py                  #       Quota enforcement
│   │   │   ├── saturation_guard.py       #       CPU/memory back-pressure
│   │   │   └── schema_error.py           #       Validation error formatting
│   │   ├── models/                       #     SQLAlchemy ORM models (9 files)
│   │   │   ├── user.py                   #       User + tier + roles
│   │   │   ├── scan.py                   #       Scan + ScanProgress + ScanFile
│   │   │   ├── vulnerability.py          #       Vulnerability findings
│   │   │   ├── audit_log.py              #       Audit log entries
│   │   │   ├── cicd.py                   #       Repository, Commit, Baseline, Delta, Webhook
│   │   │   ├── scan_history.py           #       Scan history entries
│   │   │   ├── scan_session.py           #       Scan session state
│   │   │   ├── chunk.py                  #       Scan chunk tracking
│   │   │   └── token_blacklist.py        #       JWT revocation blacklist
│   │   ├── services/                     #     Business logic (19 files)
│   │   │   ├── scan_service.py           #       Scan lifecycle orchestration
│   │   │   ├── user_service.py           #       User CRUD + tier management
│   │   │   ├── audit_service.py          #       Audit log recording
│   │   │   ├── audit_chain.py            #       Hash-chain integrity verification
│   │   │   ├── baseline_service.py       #       Baseline snapshot management
│   │   │   ├── cache_service.py          #       Redis/memory cache abstraction
│   │   │   ├── circuit_breaker.py        #       Failure rate circuit breaker
│   │   │   ├── cost_estimator.py         #       Token/cost estimation
│   │   │   ├── data_retention.py         #       Automatic data lifecycle cleanup
│   │   │   ├── delta_engine.py           #       Diff/delta calculation
│   │   │   ├── diff_detector.py          #       Git diff detection
│   │   │   ├── distributed_lock.py       #       Cross-process lock management
│   │   │   ├── github_webhook.py         #       Webhook event processing
│   │   │   ├── ingestion.py              #       Basic file ingestion
│   │   │   ├── ingestion_v2.py           #       Enterprise repo ingestion
│   │   │   ├── metrics.py                #       Prometheus metrics registry
│   │   │   ├── pr_comment_service.py     #       GitHub PR comment posting
│   │   │   ├── scan_insert_service.py    #       Batch scan result insertion
│   │   │   └── usage_aggregator.py       #       Usage recording + quota tracking
│   │   ├── orchestration/               #     Scan pipeline orchestration (13 files)
│   │   │   ├── scan_orchestrator.py      #       Master 6-phase pipeline coordinator
│   │   │   ├── session_manager.py        #       State machine + queue consumer
│   │   │   ├── chunk_dispatcher.py       #       File-to-batch assignment
│   │   │   ├── parallel_controller.py    #       Work-queue worker pool
│   │   │   ├── progress_tracker.py       #       DB-persisted progress + ETA
│   │   │   ├── report_aggregator.py      #       Finding → report generation
│   │   │   ├── git_cloner.py             #       Secure shallow clone + cache
│   │   │   ├── repo_pre_analyzer.py      #       Async GitHub API pre-check
│   │   │   ├── zip_extractor.py          #       Streaming ZIP extraction
│   │   │   ├── zip_guard.py              #       ZIP pre-validation
│   │   │   ├── cleanup_service.py        #       Temp directory cleanup
│   │   │   ├── scan_diagnostics.py       #       Watchdog + memory monitor
│   │   │   └── ai_validation_queue.py    #       AI validation orchestration
│   │   ├── scanner/                      #     Web scanner bridge (4 files)
│   │   │   ├── rule_engine.py            #       19 pattern-based rules
│   │   │   ├── risk_engine.py            #       Risk score + grade calculator
│   │   │   ├── chunk_engine.py           #       Semantic code splitter
│   │   │   └── aggregator.py             #       Dedup + noise reduction
│   │   ├── queue/                        #     Distributed queue (5 files)
│   │   │   ├── base.py                   #       Abstract queue backend
│   │   │   ├── factory.py                #       Queue backend factory
│   │   │   ├── memory_backend.py         #       In-memory priority queue
│   │   │   ├── redis_backend.py          #       Redis-backed queue
│   │   │   └── dead_letter.py            #       Dead-letter queue
│   │   ├── worker/                       #     Standalone workers (2 files)
│   │   │   ├── run.py                    #       CLI runner for workers
│   │   │   └── scan_worker.py            #       Dequeue → orchestrate → retry/DLQ
│   │   ├── ai/                           #     AI provider integrations (7 files)
│   │   │   ├── router.py                 #       Complexity-based provider selection
│   │   │   ├── confidence_engine.py      #       Rule + AI confidence merge
│   │   │   ├── normalizer.py             #       Sanitize AI JSON responses
│   │   │   ├── prompt_templates.py       #       Prompt templates
│   │   │   └── providers/                #       LLM providers
│   │   │       ├── perplexity.py         #         Perplexity API
│   │   │       ├── gemma.py              #         Gemma local model
│   │   │       └── phi3.py               #         Phi-3 local model
│   │   ├── schemas/                      #     Pydantic request/response DTOs (3 files)
│   │   │   ├── auth.py                   #       Auth DTOs
│   │   │   ├── scan.py                   #       Scan DTOs (12 models)
│   │   │   └── cicd.py                   #       CI/CD DTOs (16 models)
│   │   └── db/                           #     Database layer (4 files)
│   │       ├── session.py                #       Async session (PostgreSQL + SSL)
│   │       ├── base.py                   #       Declarative base
│   │       ├── safe_model.py             #       Safe column mixin
│   │       └── schema_validator.py       #       Schema validation
│   │
│   ├── engine/                           #   Static analysis engine (31 files)
│   │   ├── models.py                     #     EngineRule + EngineFinding dataclasses
│   │   ├── detection_engine.py           #     Core regex pattern matching
│   │   ├── rule_loader.py               #     YAML rule index (LRU cached)
│   │   ├── pipeline.py                   #     12-stage scan pipeline orchestrator
│   │   ├── rule_intelligence.py          #     7 capabilities + 4 logic detectors
│   │   ├── clustering.py                 #     Vulnerability clustering + noise reduction
│   │   ├── confidence_calibration.py     #     Context-aware confidence adjustment
│   │   ├── confidence_scorer.py          #     Signal-based confidence scoring + capping
│   │   ├── context_detection.py          #     Route/DB/tenant/bulk-data signal detection
│   │   ├── context_gating.py             #     Framework-aware rule activation
│   │   ├── dataflow_analysis.py          #     Taint tracking (source → sink)
│   │   ├── deduplication.py              #     Semantic + exact + overlap dedup
│   │   ├── developer_learning.py         #     Developer-facing explanations
│   │   ├── exploit_chains.py             #     Multi-step attack chain detection
│   │   ├── exploit_graph.py              #     Attack graph builder (nodes/edges/paths)
│   │   ├── false_positive_control.py     #     5-technique FP reduction
│   │   ├── file_classifier.py            #     Language detection from path
│   │   ├── finding_aggregation.py        #     Finding grouping + dedup
│   │   ├── framework_detector.py         #     Project-level framework detection
│   │   ├── logic_detectors.py            #     Race conditions, timing attacks, supply chain
│   │   ├── remediation_engine.py         #     Automated fix generation (CWE-based)
│   │   ├── result_accuracy.py            #     Result accuracy pipeline
│   │   ├── rule_debugger.py              #     Debug report for --debug-rule
│   │   ├── rule_preconditions.py         #     Rule pre-execution checks
│   │   ├── rule_profiler.py              #     Per-rule execution heatmap
│   │   ├── scan_scope.py                 #     Scan exclusion + self-scan protection
│   │   ├── severity.py                   #     CVSS scoring + LOC risk density
│   │   ├── streaming_scanner.py          #     Large file streaming (16KB chunks)
│   │   ├── worker.py                     #     Process pool scan workers
│   │   ├── yaml_scanner.py              #     Dedicated YAML scanner (anti-billion-laughs)
│   │   └── ai_validation.py              #     AI-based finding validation
│   │
│   ├── ai/                               #   AI refinement layer (3 files)
│   │   ├── codex_client.py               #     OpenAI Codex CLI client
│   │   ├── report_refiner.py             #     FP filtering via Codex
│   │   └── verdict_engine.py             #     Project-level risk verdict
│   │
│   ├── cli/                              #   CLI entry point (10 files)
│   │   ├── cli.py                        #     Main CLI (argparse)
│   │   ├── commands/
│   │   │   ├── scan_command.py           #       `secureai scan` orchestrator
│   │   │   ├── rules_command.py          #       `secureai rules` lister
│   │   │   └── version_command.py        #       `secureai version`
│   │   ├── scanner/
│   │   │   ├── directory_walker.py       #       Recursive file discovery
│   │   │   ├── report_writer.py          #       JSON report generation
│   │   │   └── result_formatter.py       #       ANSI terminal output
│   │   └── utils/
│   │       ├── file_filter.py            #       Binary detection + skip
│   │       ├── ignore_loader.py          #       .secureaiignore parser
│   │       └── language_detector.py      #       Language classification
│   │
│   ├── rules/                            #   1,014 YAML detection rules
│   │   ├── injection/                    #     SQL, NoSQL, LDAP, XPath, SSTI, CRLF (218)
│   │   ├── auth/                         #     JWT, OAuth, SAML, IDOR, business logic (178)
│   │   ├── devops/                       #     K8s, Docker, Terraform, CI/CD, cloud (134)
│   │   ├── crypto/                       #     Weak crypto, hardcoded keys (104)
│   │   ├── framework_misuse/             #     Django, Flask, Spring, etc. (87)
│   │   ├── deserialization/              #     Pickle, YAML, Java/PHP/.NET (58)
│   │   ├── rce/                          #     eval/exec, process injection (51)
│   │   ├── secrets/                      #     API keys, passwords, tokens (50)
│   │   ├── path_traversal/              #     Directory traversal, ZIP slip (47)
│   │   ├── xss/                          #     Reflected, stored, DOM-based (47)
│   │   └── ssrf/                         #     SSRF, cloud metadata, DNS rebinding (40)
│   │
│   ├── tests/                            #   Integration tests
│   │   ├── conftest.py                   #     Shared fixtures
│   │   └── test_cicd_lifecycle.py        #     CI/CD lifecycle tests
│   ├── rule-tests/                       #   Rule-specific tests
│   │   ├── run_tests.py                  #     Test runner
│   │   ├── config.yaml                   #     Test configuration
│   │   ├── conftest.py                   #     Rule test fixtures
│   │   └── <category>/                   #     Per-category test suites
│   │
│   ├── k8s/                              #   Kubernetes deployment
│   │   ├── helm/                         #     Helm chart + templates
│   │   └── monitoring/                   #     Grafana + alert rules
│   ├── scripts/
│   │   ├── entrypoint.sh                 #     Docker entrypoint (migrations + uvicorn)
│   │   └── migrate.py                    #     Alembic migration runner
│   ├── alembic/                          #   Database migrations
│   │   ├── env.py                        #     Alembic environment config
│   │   ├── versions/                     #     Migration scripts
│   │   └── script.py.mako               #     Migration template
│   ├── docs/
│   │   ├── MIGRATION_CHECKLIST.md
│   │   └── SUPABASE_MIGRATIONS.md
│   │
│   ├── setup.py                          #   CLI installer (pip install -e .)
│   ├── requirements.txt                  #   Python dependencies (18 packages)
│   ├── Dockerfile                        #   Multi-stage, non-root, tini PID1
│   └── docker-compose.yml               #   Dev/prod compose config
│
├── src/                                  # Next.js frontend
│   ├── app/                              #   App Router pages (12 pages)
│   │   ├── layout.tsx                    #     Root layout + providers
│   │   ├── page.tsx                      #     Landing page
│   │   ├── login/page.tsx                #     OAuth login
│   │   ├── auth/callback/page.tsx        #     OAuth callback handler
│   │   ├── dashboard/page.tsx            #     Stats dashboard
│   │   ├── scan/page.tsx                 #     New scan
│   │   ├── results/page.tsx              #     Scan results
│   │   ├── history/page.tsx              #     Scan history
│   │   ├── cicd/page.tsx                 #     CI/CD pipelines
│   │   ├── compliance/page.tsx           #     SOC2 + GDPR
│   │   ├── admin/page.tsx                #     Admin panel
│   │   ├── settings/page.tsx             #     User settings
│   │   └── exploit-graph/page.tsx        #     Attack graph visualization
│   ├── components/                       #   Reusable components (30+ files)
│   │   ├── layout/                       #     AppShell, Header, ClientProviders
│   │   ├── auth/                         #     AuthGuard, ApiEventInterceptor, LogoutModal, RepoSelector
│   │   ├── ui/                           #     Badge, EmptyState, Modal, ProgressBar, Skeleton, Tabs
│   │   ├── scan/                         #     CodePasteEditor, FileUploader, ProgressTracker, ScanConfigPanel, UsageSummary
│   │   ├── results/                      #     10 results components
│   │   ├── cicd/                         #     ConnectPipelineModal, PipelineDetail, PipelineList
│   │   ├── landing/                      #     PlansSection
│   │   └── compliance/                   #     (inline in page)
│   ├── api/                              #   API client layer (8 files)
│   │   ├── apiClient.ts                  #     Core fetch wrapper + interceptors
│   │   ├── auth.ts, scans.ts, cicd.ts    #     Domain API modules
│   │   ├── compliance.ts, usage.ts       #     Domain API modules
│   │   ├── metrics.ts                    #     Health/metrics API
│   │   └── index.ts                      #     Barrel export
│   ├── store/                            #   Zustand state stores (3 files)
│   │   ├── authStore.ts                  #     Auth state + RBAC
│   │   ├── scanStore.ts                  #     Scan lifecycle
│   │   └── historyStore.ts              #     Scan history
│   ├── lib/                              #   Utilities (3 files)
│   │   ├── api.ts                        #     Legacy HTTP client
│   │   ├── errors.ts                     #     Error types
│   │   └── exportReport.ts              #     JSON/CSV report export
│   └── types/
│       └── security.ts                   #     TypeScript type definitions
│
├── secureai-agent-extension/             # VS Code pixel-agent extension
│   ├── src/
│   │   ├── extension.ts                  #     Entry point + file watcher registration
│   │   ├── fileWatcher.ts                #     Watches secureai-report.json changes
│   │   ├── eventBridge.ts                #     Translates report → animation stages
│   │   └── webviewProvider.ts            #     Canvas 2D pixel-agent scene
│   ├── package.json, tsconfig.json       #     Extension manifest + TS config
│   ├── esbuild.js                        #     Build script
│   └── test/integration-test.js          #     57 integration tests
│
├── .github/workflows/deploy.yml          # CI/CD: Test → Migrate → Deploy
├── package.json                          # Frontend dependencies
├── next.config.ts                        # CSP headers, env-aware
├── eslint.config.mjs                     # Security ESLint rules
└── postcss.config.mjs                    # PostCSS (Tailwind)
```

---

## Getting Started

### Prerequisites

- Python 3.12+
- Node.js 20+
- PostgreSQL 15+ (or Supabase project)
- Git

### CLI Installation (Standalone Scanner)

```bash
cd backend
pip install -e .

# Scan a project
secureai scan /path/to/project

# With AI refinement (requires Codex CLI)
secureai setup-ai
secureai scan /path/to/project --ai
```

### Backend Setup (Web Application)

```bash
cd backend

python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux/macOS

pip install -r requirements.txt

cp .env.example .env
# Edit .env: DATABASE_URL, JWT_SECRET_KEY, ENCRYPTION_KEY, OAuth credentials

python -m uvicorn app.main:app --host 0.0.0.0 --port 5000 --reload
```

### Frontend Setup

```bash
npm install
npm run dev            # http://localhost:3000
```

### Docker

```bash
cd backend
docker build -t secureai-analyzer .
docker run -p 5000:8000 --env-file .env secureai-analyzer

# Or with docker-compose
docker-compose up -d
```

---

## CLI — `secureai`

Pip-installable CLI tool for local SAST scanning. Entry point: `cli/cli.py` → `main()`.

### Commands

| Command | Description |
|---------|-------------|
| `secureai scan <path>` | Scan a project or file |
| `secureai rules` | List loaded detection rules |
| `secureai version` | Show version, rule stats, Python version |
| `secureai setup-ai` | Install OpenAI Codex CLI for AI refinement |

### Scan Flags

| Flag | Description |
|------|-------------|
| `--output <path>` | Custom report output path (default: `secureai-report.json`) |
| `--severity <level>` | Filter by minimum severity (critical/high/medium/low) |
| `--lang <language>` | Restrict to a single language |
| `--json` | Output JSON to stdout |
| `--workers <N>` | Number of parallel workers (default: CPU count) |
| `--confidence-threshold <level>` | Minimum confidence (high/medium/low) |
| `--show-low-confidence` | Include low-confidence findings |
| `--debug-rule <rule_id>` | Debug mode for a specific rule |
| `--debug-file <path>` | Debug mode for a specific file |
| `--ai` | Enable AI refinement via Codex |

### CLI Module Reference

#### `cli/cli.py`

| Function | Description |
|----------|-------------|
| `_build_parser()` | Builds argparse CLI with scan/rules/version/setup-ai subcommands |
| `main()` | Entry point — parses args, dispatches to subcommand handler |

#### `cli/commands/scan_command.py`

| Function | Parameters | Description |
|----------|-----------|-------------|
| `run_scan(...)` | `path, output, severity, lang, json_output, show_progress, workers, confidence_threshold, show_low_confidence, debug_rule, debug_file, ai_refine` | Full scan pipeline: discover → read → context → parallel scan → dedup → filter → aggregate → output → AI refine |
| `_scan_worker(args)` | `args: tuple` | Worker function for `ProcessPoolExecutor` |
| `_init_worker_with_context(ctx_dict)` | `ctx_dict: dict` | Worker initializer with project context |
| `_init_worker()` | — | Worker initializer without context |
| `_deduplicate_finding_dicts(findings)` | `findings: list` | Deduplicates by `detection_id` |
| `_read_file_safe(path)` | `path: str` | Reads file with error handling |

#### `cli/commands/rules_command.py`

| Function | Parameters | Description |
|----------|-----------|-------------|
| `run_rules(lang, severity, category)` | Filter params | Prints loaded rules filtered by criteria |

#### `cli/commands/version_command.py`

| Function | Description |
|----------|-------------|
| `run_version()` | Prints version, rule stats, Python version |

#### `cli/scanner/directory_walker.py`

| Function | Parameters | Description |
|----------|-----------|-------------|
| `discover_files(root_path, lang_filter)` | `root_path: str, lang_filter: Optional[str]` | Walks directory tree returning `List[Tuple[str, str]]` (path, language) |

#### `cli/scanner/report_writer.py`

| Function | Parameters | Description |
|----------|-----------|-------------|
| `write_report(findings, output_path, scan_target, files_scanned, elapsed_sec, languages)` | All params | Writes JSON report with summary stats |

#### `cli/scanner/result_formatter.py`

| Function | Description |
|----------|-------------|
| `print_banner()` | ASCII art banner |
| `print_scan_start(path, file_count, lang_count)` | Scan initiation info |
| `print_progress(current, total, filename)` | Progress bar |
| `print_findings(findings, severity_filter)` | Pretty-prints findings with severity symbols |
| `print_summary(findings, elapsed_sec, files_scanned)` | Aggregated scan summary |

#### `cli/utils/language_detector.py`

| Function | Description |
|----------|-------------|
| `detect_language(file_path)` | Detects language from file path |
| `get_supported_languages()` | Returns supported language list |
| `summarize_languages(files)` | Language count summary |

#### `cli/utils/file_filter.py`

| Function | Description |
|----------|-------------|
| `is_binary_file(file_path, sample_size)` | Detects binary files by null byte sampling |
| `should_skip(file_path)` | Returns True if file should be skipped |

#### `cli/utils/ignore_loader.py`

| Function/Class | Description |
|----------------|-------------|
| `_IgnoreRule` (NamedTuple) | Parsed ignore-file rule (pattern, dir_only, anchored) |
| `load_ignore_patterns(root_path)` | Parses `.secureaiignore` into rule list |
| `should_ignore(rel_path, rules, is_dir)` | Tests if path matches any ignore rule |
| `should_ignore_dir(dirname, rel_dir_path, rules)` | Tests if directory should be ignored |

---

## Detection Engine — Module Reference

The engine is a 31-file static analysis core located in `backend/engine/`. All modules are picklable for multiprocess execution via `ProcessPoolExecutor`.

### `engine/models.py` — Data Models

| Class | Description |
|-------|-------------|
| `EngineRule` (dataclass) | Frozen rule definition with 30+ fields (patterns, anti-patterns, preconditions, detection_layer, etc.) |
| `CompiledRule` (dataclass) | Rule with pre-compiled regex patterns for execution |
| `PatternMatch` (dataclass) | Single pattern match result (index, offsets, line, text) |
| `EngineFinding` (dataclass) | Full vulnerability finding with 35+ fields, `to_dict()`/`from_dict()` |

### `engine/detection_engine.py` — Core Matching

| Function | Parameters | Description |
|----------|-----------|-------------|
| `generate_detection_id(rule_id, file_name, line, matched_pattern)` | All params | SHA256-based unique detection ID |
| `check_anti_patterns(content_lower, anti_patterns)` | `content_lower, anti_patterns` | Returns True if any anti-pattern found |
| `detect_in_file(content, file_name, rules)` | `content, file_name, rules` | Core matching logic; returns `List[EngineFinding]` |

### `engine/rule_loader.py` — Rule Loading

| Function/Class | Description |
|----------------|-------------|
| `load_rules(rules_dir)` | Loads all YAML rules from directory; returns `RuleIndex` |
| `get_rule_index()` | `@lru_cache` singleton accessor |
| `RuleIndex` class | `rules_for_language()`, `rules_for_category()`, `get_rule()`, `all_rules`, `languages`, `categories`, `stats` |
| `_parse_rule(raw, source_path)` | Parses single YAML dict into `EngineRule` |
| `_sanitize_regex_pattern(pattern)` | Cleans/validates regex patterns |
| `_extract_pattern_strings(raw_patterns, flags_spec)` | Extracts (pattern, flags) tuples from YAML |

### `engine/pipeline.py` — Scan Pipeline

| Function | Description |
|----------|-------------|
| `scan_files(files, progress_callback)` | Main 16+ step pipeline orchestrator |
| `scan_files_with_ai_validation(files, progress_callback)` | Extended scan with async AI validation |
| `_get_worker_count()` | Determines optimal `ProcessPoolExecutor` worker count |
| `_serialize_rules(rules)` | Serializes rules for cross-process transfer |
| `_enrich_developer_explanations(findings)` | Attaches developer learning explanations |

### `engine/framework_detector.py` — Framework Detection

| Function/Class | Description |
|----------------|-------------|
| `detect_project_context(root_path, file_list)` | Scans project for frameworks, languages, ecosystems; returns `ProjectContext` |
| `ProjectContext` (dataclass) | Detected frameworks, languages, ecosystems, manifest files, with `has_framework()`, `to_dict()`/`from_dict()` |
| `FrameworkIndicator` (dataclass) | Framework detection signature (marker files, dependency patterns, imports) |
| `is_dependency_manifest(file_name)` | Checks if file is a package manifest |

### `engine/context_detection.py` — Context Signals

| Function | Description |
|----------|-------------|
| `detect_route_decorators(content)` | Finds route decorator line numbers |
| `detect_database_queries(content)` | Finds database query line numbers |
| `has_tenant_filter(content, start_line, end_line)` | Checks for tenant filtering in range |
| `has_bulk_data_return(content, start_line, end_line)` | Checks for bulk data patterns |
| `evaluate_context_signals(content, match_line, route_lines, query_lines)` | Evaluates all signals around a match |
| `adjust_confidence_by_signals(...)` | Adjusts confidence by context |
| `get_rule_context_requirements(rule_id)` | Returns context requirements for rule |
| `should_suppress_finding(rule_id, signals, requirements)` | Determines if finding should be suppressed |

### `engine/context_gating.py` — Rule Gating

| Function | Description |
|----------|-------------|
| `should_rule_execute(rule_id, rule_language, file_path, detected_frameworks)` | Determines if rule should run on file |
| `filter_rules_for_file(rules, file_path, file_language, detected_frameworks)` | Filters rules applicable to a specific file |
| `is_valid_file_for_language(file_path, rule_language)` | Validates file extension matches rule language |
| `get_rule_framework(rule_id)` | Extracts framework from rule_id prefix |

### `engine/confidence_scorer.py` — Confidence Scoring

| Function/Class | Description |
|----------------|-------------|
| `rescore_finding(finding, file_content)` | Full contextual rescoring; returns `ScoringResult` |
| `apply_confidence_rescoring(findings, file_contents)` | Batch rescoring; returns stats dict |
| `classify_input_source(code_snippet, surrounding_context)` | Classifies data as USER_INPUT/ENVIRONMENT/NETWORK/INTERNAL/UNKNOWN |
| `detect_authorization_check(file_content, finding_line, radius)` | Detects auth checks near finding |
| `detect_safe_patterns(file_content, finding_line, rule_id, vuln_family, radius)` | Detects safe coding patterns |
| `has_server_side_http_library(file_content)` | SSRF validation: checks for server-side HTTP libs |
| `has_user_input_and_filesystem_sink(file_content, finding_line, radius)` | Path traversal: checks user input + filesystem sink |
| `InputSource` (enum) | USER_INPUT, ENVIRONMENT, NETWORK, INTERNAL, UNKNOWN |
| `ConfidenceLevel` (enum) | HIGH, MEDIUM, LOW |
| `ScoringResult` (dataclass) | Full rescoring output |

### `engine/confidence_calibration.py` — Calibration

| Function | Description |
|----------|-------------|
| `calibrate_confidence(findings)` | Applies context and corroboration bonuses. Formula: `base + min(signals×5, 15) + min(corr×7, 20)` |

### `engine/deduplication.py` — Deduplication

| Function | Description |
|----------|-------------|
| `deduplicate_findings(findings)` | Full pipeline: semantic → exact → overlap → category → sort |
| `merge_semantic_family(findings)` | Merges same vulnerability_family in same file |
| `deduplicate_exact(findings)` | Removes exact duplicates by `detection_id` |
| `collapse_overlapping_ranges(findings, line_proximity)` | Collapses findings within N lines |
| `merge_category_hits(findings)` | Merges same-category findings in same region |

### `engine/finding_aggregation.py` — Aggregation

| Function | Description |
|----------|-------------|
| `aggregate_findings(findings)` | Groups findings by (rule_id, file_name) with occurrence counts |
| `strict_deduplicate(findings)` | Strict dedup by `detection_id` |
| `aggregate_finding_dicts(findings)` | Aggregates finding dicts for CLI output |

### `engine/false_positive_control.py` — FP Reduction

| Function | Description |
|----------|-------------|
| `apply_false_positive_control(findings, file_contents)` | Entry point: runs all 5 FP reduction techniques |
| `_apply_framework_validation(...)` | Validates framework presence, downgrades if missing |
| `_apply_sanitization_detection(...)` | Detects sanitization patterns near findings |
| `_apply_test_file_suppression(findings)` | Downgrades test file findings |
| `_apply_safe_pattern_detection(...)` | Detects safe patterns, applies penalty |
| `_apply_comment_detection(...)` | Penalizes findings on commented-out lines |

### `engine/dataflow_analysis.py` — Taint Tracking

| Function/Class | Description |
|----------------|-------------|
| `analyze_file_taint(file_name, content)` | Complete taint analysis on single file; returns `FileTaintMap` |
| `apply_dataflow_analysis(findings, file_contents)` | Applies taint analysis to all findings |
| `get_dataflow_stats(file_contents)` | Comprehensive dataflow statistics |
| `TaintSource` (dataclass) | User-controlled input source |
| `TaintSink` (dataclass) | Dangerous sink |
| `TaintPropagation` (dataclass) | Taint assignment propagation |
| `TaintChain` (dataclass) | Source → sink taint chain with confidence boost |
| `FileTaintMap` (dataclass) | Per-file taint analysis result |

### `engine/exploit_chains.py` — Chain Detection

| Function | Description |
|----------|-------------|
| `detect_exploit_chains(findings)` | Detects multi-step attack chains from findings |
| `generate_chain_summary(findings)` | Generates summary of detected chains |
| `_chain_matches(chain, rule_ids, families)` | Tests if a chain matches finding set |
| `_emit_chain_finding(...)` | Creates synthetic chain finding |

### `engine/exploit_graph.py` — Attack Graph

| Function/Class | Description |
|----------------|-------------|
| `build_exploit_graph(findings, file_contents)` | Builds full graph with 7 steps (nodes, edges, paths, scoring) |
| `ExploitGraph` class | `add_node()`, `add_edge()`, `get_neighbors()`, `get_predecessors()`, `to_dict()` |
| `GraphNode` (dataclass) | Vulnerability node (type, severity, privilege_level, exposure_level) |
| `GraphEdge` (dataclass) | Relationship edge (type, weight, label) |
| `AttackPath` (dataclass) | Discovered attack path with total_weight |

### `engine/severity.py` — Risk Scoring

| Function | Description |
|----------|-------------|
| `compute_finding_risk_score(finding)` | Weighted risk from severity × confidence × exploitability |
| `normalize_severity(...)` | Normalizes severity by risk thresholds |
| `apply_severity_normalization(findings)` | Batch severity normalization |
| `compute_repository_risk_metrics(findings, file_contents, total_files)` | Full repo risk metrics |
| `compute_normalized_security_score(risk_density)` | `100 × e^(−4000 × risk_density)` exponential decay score |
| `compute_risk_density(findings, loc)` | Weighted risk per LOC |
| `compute_severity_distribution(findings)` | Counts per severity level |
| `compute_project_risk_classification(...)` | Returns Low/Moderate/High/Critical |

### `engine/rule_intelligence.py` — Intelligence Layer

7 capabilities + 4 logic detectors applied to every finding:

| Function | Description |
|----------|-------------|
| `apply_rule_intelligence(findings, rule_index, file_contents)` | Main entry: orchestrates all capabilities |
| `_apply_detection_layer(...)` | Cap 1: Layer-2 correlation scoring |
| `_apply_attack_surface(...)` | Cap 2: API/internal surface boost |
| `_apply_line_level_anti_pattern(...)` | Cap 3: Proximity anti-pattern checking |
| `_apply_related_rules_correlation(...)` | Cap 4: Cross-finding linkage |
| `_apply_privilege_context(...)` | Cap 5: Privilege escalation calibration |
| `_apply_chain_detection(...)` | Cap 6: Multi-function chain evidence |
| `_apply_taint_path_evidence(...)` | Cap 6b: Taint path evidence |
| `_apply_business_logic(...)` | Cap 6c: Business logic risk |
| `_recalibrate_confidence(finding)` | Cap 7: Synthesize all modifiers |
| `_detect_multitenant_isolation_bypass(...)` | Logic L1: LOGIC-MT-001 |
| `_detect_idor_patterns(...)` | Logic L2: LOGIC-IDOR-001 |
| `_detect_header_privilege_trust(...)` | Logic L3: LOGIC-PRIV-001 |
| `_detect_multitenant_list_comprehension(...)` | Logic L4: LOGIC-MT-009 |

### `engine/logic_detectors.py` — Logic Vulnerability Detectors

| Function | Description |
|----------|-------------|
| `apply_logic_detectors(findings, file_contents)` | Main entry: runs all detectors |
| `_detect_async_race_conditions(file_lines)` | Shared mutable state across async boundaries (LOGIC-RACE-001) |
| `_detect_timing_attacks(file_lines)` | Non-constant-time comparisons in auth (LOGIC-TIMING-001) |
| `_detect_supply_chain_risks(file_lines)` | Dependency confusion (LOGIC-SUPPLY-001/002/003) |
| `_detect_dangerous_build_scripts(file_lines)` | Dangerous npm scripts (LOGIC-SUPPLY-004) |
| `_detect_rate_limit_race(file_lines)` | Non-atomic cache get/set (LOGIC-RACE-002) |
| `_apply_framework_context_validation(...)` | Validates framework imports |

### `engine/remediation_engine.py` — Automated Fix Generation

| Function | Description |
|----------|-------------|
| `generate_fix(finding, file_content)` | Generates complete fix dict (vulnerable_code, secure_fix, explanation, principle, practice) |
| `apply_remediation(findings, file_contents)` | Attaches `remediation_fix` to all findings |
| `get_remediation_report(findings, file_contents)` | Standalone remediation report |
| `get_supported_cwe_list()` | CWEs with fix templates |
| `get_supported_languages()` | Languages with fix templates |

### `engine/developer_learning.py` — Developer Explanations

| Function | Description |
|----------|-------------|
| `generate_developer_explanation(finding)` | Structured explanation (CWE knowledge + category fallbacks) |
| `generate_batch_explanations(findings)` | Batch explanation generation |

### `engine/streaming_scanner.py` — Large File Handling

| Function | Description |
|----------|-------------|
| `scan_file_content(content, patterns)` | Dispatcher: whole-file (<256KB) or streaming (16KB chunks, 4KB overlap) |
| `build_line_offset_table(content)` | Pre-computes line offsets for O(log n) lookup |
| `offset_to_line(offset, line_table)` | Binary search offset → line conversion |
| `extract_code_snippet(content, line_number, context_lines, max_chars)` | Surrounding code extraction |

### `engine/worker.py` — Process Pool Workers

| Function | Description |
|----------|-------------|
| `worker_init()` | `ProcessPoolExecutor` initializer: loads ALL rules, compiles regex |
| `worker_scan_file(file_content, file_name, language)` | Scans single file using pre-compiled rules |
| `worker_scan_file_safe(...)` | Crash-safe wrapper returning structured result dict |
| `worker_set_project_context(ctx_dict)` | Sets project context from main process |
| `worker_get_profiler_snapshot()` | Returns per-process profiler snapshot |

### `engine/yaml_scanner.py` — YAML Scanner

| Function | Description |
|----------|-------------|
| `scan_yaml_file(content, file_name, yaml_rules, language)` | YAML-specific scanner with safety limits (anti-billion-laughs) |
| `validate_yaml_structure(content, file_name)` | Validates YAML is parseable and not malicious |

### `engine/rule_profiler.py` — Performance Profiling

| Class/Function | Description |
|----------------|-------------|
| `RuleProfiler` class | Thread-safe profiler: `record_execution()`, `get_heatmap()`, `get_summary()`, `merge_snapshot()` |
| `RuleStats` (dataclass) | Per-rule stats (executions, total_time, max_time, matches, slow_executions) |
| `analyze_regex_safety(rule_id, pattern_strs)` | Detects dangerous regex constructs |
| `analyze_slow_rules(profiler)` | Optimization suggestions for slow rules |
| `generate_full_report(profiler, scan_duration_s, files_scanned)` | Complete profiling report |

### `engine/rule_debugger.py` — Debug Reports

| Class/Function | Description |
|----------------|-------------|
| `RuleDebugReport` class | Structured debug report with pattern results, anti-patterns, context signals, confidence modifiers |
| `generate_debug_report(rule_id, finding, file_content)` | Full debug report for a finding |
| `format_debug_summary(findings, debug_rule_id, file_contents)` | Formats `--debug-rule` output |

### `engine/rule_preconditions.py` — Rule Pre-checks

| Function/Class | Description |
|----------------|-------------|
| `RulePreconditions` class | 10-field precondition set (file_types, required_frameworks, exclude_educational, etc.) |
| `evaluate_preconditions(...)` | Evaluates all preconditions; returns (should_run, reason) |
| `parse_preconditions_from_rule_dict(rule_dict)` | Parses preconditions from YAML rule dict |

### `engine/scan_scope.py` — Scope Control

| Function | Description |
|----------|-------------|
| `should_exclude_path(file_path)` | Master exclusion check |
| `filter_scan_targets(file_paths, report_output_path)` | Filters file list removing excluded paths |
| `is_test_file(file_name)` | Checks if file matches test patterns |
| `detect_self_scan(scan_root)` | Detects if scanning own source |
| `is_report_file(file_path)` | Checks if file is a scan report |
| `is_dependency_lock_file(file_path)` | Checks for lock files |

### `engine/file_classifier.py` — Language Classification

| Function | Description |
|----------|-------------|
| `classify_language(file_path)` | Classifies file language from path/extension |
| `should_skip_file(file_path)` | Checks if file should be skipped (binary, dependency) |
| `is_frontend_context(file_path, extension)` | Determines if file is frontend context |

### `engine/clustering.py` — Finding Clustering

| Function | Description |
|----------|-------------|
| `cluster_findings(findings)` | Clusters findings by proximity and category |
| `_apply_noise_reduction(findings)` | Removes low-signal noise |

### `engine/result_accuracy.py` — Accuracy Pipeline

| Function | Description |
|----------|-------------|
| `apply_result_accuracy_pipeline(findings, file_contents, threshold, show_low)` | Full pipeline: strict dedup → recalibration → confidence filtering |
| `recalibrate_confidence(finding, file_content)` | Recalibrates based on detection context |
| `filter_by_confidence(findings, threshold, show_low)` | Filters by confidence threshold |

### `engine/ai_validation.py` — AI Validation

| Function | Description |
|----------|-------------|
| `batch_validate_findings(findings, max_concurrent, max_validations)` | Async batch validation with concurrency limit |
| `validate_finding_with_ai(finding, ai_config)` | Async single-finding validation via AI HTTP POST |

---

## AI Refinement Layer

Located in `backend/ai/`. Provides local AI-powered false-positive filtering and project-level risk verdict generation. Uses OpenAI Codex CLI (runs locally via subprocess — no API keys required).

### `ai/codex_client.py` — Codex CLI Client

| Function | Description |
|----------|-------------|
| `ensure_codex_installed()` | Checks for Codex CLI binary; auto-installs via npm if missing. Returns True if ready. |
| `ask_codex(prompt)` | Sends prompt to local Codex CLI subprocess; returns response text or None on failure |
| `ask_codex_json(prompt)` | Sends prompt and parses JSON response; returns dict or None |
| `_codex_binary()` | Resolves Codex binary path (npx fallback) |
| `_build_codex_command(prompt)` | Constructs subprocess command array |

### `ai/report_refiner.py` — Finding Refinement

| Constant/Function | Description |
|--------------------|-------------|
| `HIGH_CONFIDENCE_THRESHOLD = 70` | Findings at or above this bypass AI analysis |
| `refine_findings(findings, json_output)` | Refines findings through Codex. High-confidence (>=70) bypass AI. Medium/low analyzed individually. False positives removed. Returns `(refined_findings, stats)`. |
| `write_ai_report(refined_findings, stats, verdict, output_path)` | Writes enriched AI report to JSON file |
| `_analyze_finding(finding)` | Sends single finding to Codex for verdict |
| `_build_analysis_prompt(finding)` | Constructs analysis prompt with code snippet + context |
| `_effective_confidence(finding)` | Extracts confidence from finding dict |

### `ai/verdict_engine.py` — Risk Verdict

| Constant/Function | Description |
|--------------------|-------------|
| `SEVERITY_WEIGHT = {critical: 10, high: 5, medium: 2, low: 1}` | Severity weighting for heuristic risk |
| `generate_verdict(findings, stats)` | Generates project-level risk verdict via Codex. Returns dict: risk_level, vulnerabilities, recommendation, raw_text |
| `print_verdict(verdict)` | Prints formatted verdict to terminal with color |
| `_calculate_heuristic_risk(findings)` | Fallback heuristic: Clean/Low/Medium/High/Critical based on weighted sum |
| `_build_verdict_prompt(findings, stats)` | Constructs project verdict prompt |
| `_collect_vuln_types(findings)` | Aggregates vulnerability type counts |

### CLI AI Integration

```bash
# Install Codex CLI
secureai setup-ai

# Scan with AI refinement
secureai scan /project --ai

# AI Pipeline:
# 1. Normal scan produces findings
# 2. High-confidence findings (>=70) pass through unchanged
# 3. Medium/low-confidence analyzed by Codex
#    (verdict: true_positive / false_positive / needs_review)
# 4. False positives removed
# 5. Project-level risk verdict generated
# 6. Enriched AI report written to secureai-report-ai.json
```

---

## Web Backend — Module Reference

### API Layer (`app/api/`)

| File | Key Endpoints |
|------|-------------|
| `auth.py` | Google/GitHub OAuth redirects, `GET /auth/me`, `POST /auth/refresh`, `POST /auth/logout`, `PUT /auth/user/update` |
| `scans.py` | `POST /scan/start`, `POST /scan/upload` (256KB chunked streaming), `GET /scan/{id}/status`, `GET /scan/{id}/result`, `GET /scan/{id}/report`, `DELETE /scan/{id}`, `POST /scan/{id}/cancel`, `POST /scan/compare`, enrichment endpoints |
| `repos.py` | Repository management endpoints |
| `cicd.py` | `POST /cicd/pipelines`, `GET /cicd/pipelines`, `POST /cicd/pipelines/{id}/connect`, baselines, timelines |
| `webhooks.py` | GitHub webhook receiver — HMAC signature verification, push/PR event handling |
| `usage.py` | `GET /usage/quota`, `GET /usage/current`, `GET /usage/estimate`, `GET /usage/tiers` |
| `compliance.py` | `GET /compliance/status`, `GET /compliance/audit-log`, `POST /compliance/audit-verify`, GDPR delete/export |
| `metrics.py` | `GET /health`, `GET /health/ready`, `GET /health/deep`, `GET /metrics` |
| `file_viewer.py` | Source code viewer for vulnerability context |

### Auth Layer (`app/auth/`)

| File | Key Functions |
|------|-------------|
| `jwt_handler.py` | `create_access_token()`, `create_refresh_token()`, `decode_token()`, `revoke_token()`, token JTI blacklist |
| `oauth_google.py` | `exchange_google_code()`, `get_google_user_info()` — server-side authorization code exchange |
| `oauth_github.py` | `exchange_github_code()`, `get_github_user_info()`, `get_github_repos()` — server-side code exchange |
| `permissions.py` | RBAC system: `require_role()`, `require_permission()`, `check_permission()`, role hierarchy (admin > auditor > user) |
| `admin.py` | Admin-only operations: user management, tier changes, system controls |

### Middleware Stack (`app/middleware/`)

Applied in order to every request:

| File | Description |
|------|-------------|
| `security_headers.py` | CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy |
| `rate_limiter.py` | SlowAPI rate limiting per endpoint + user tier |
| `tier_limits.py` | Per-tier resource enforcement (scan limits, file size, AI tokens) |
| `request_size_limit.py` | Max request body size (512MB) |
| `tenant_context.py` | Injects tenant/user context into request state |
| `abuse_detector.py` | Detects abuse patterns (rapid-fire requests, credential stuffing) |
| `quota.py` | Quota enforcement (daily scans, token limits) |
| `saturation_guard.py` | CPU/memory back-pressure: rejects requests when system overloaded |
| `schema_error.py` | Pydantic validation error formatting |

### Models (`app/models/`)

| File | Tables | Description |
|------|--------|-------------|
| `user.py` | `users` | User profile, tier, roles, OAuth provider |
| `scan.py` | `scans`, `scan_progress`, `scan_files` | Scan lifecycle, progress tracking, per-file metadata |
| `vulnerability.py` | `vulnerabilities` | Finding records with severity, confidence, code snippet |
| `audit_log.py` | `audit_logs` | Hash-chained audit entries |
| `cicd.py` | `repositories`, `commits`, `baselines`, `deltas`, `webhooks` | CI/CD pipeline data |
| `scan_history.py` | `scan_history` | Historical scan summaries |
| `scan_session.py` | `scan_sessions` | Session state tracking |
| `chunk.py` | `scan_chunks` | Chunk-level scan tracking |
| `token_blacklist.py` | `token_blacklist` | Revoked JWT JTIs |

### Services Layer (`app/services/`)

| File | Key Functions | Description |
|------|-------------|-------------|
| `scan_service.py` | `start_scan()`, `get_status()`, `get_result()`, `cancel_scan()` | Scan lifecycle orchestration |
| `user_service.py` | `get_or_create_user()`, `update_profile()`, `get_stats()` | User CRUD + tier management |
| `audit_service.py` | `log_event()`, `query_audit_log()` | Audit log recording |
| `audit_chain.py` | `verify_chain()`, `compute_hash()` | SHA256 hash-chain integrity verification |
| `baseline_service.py` | `create_baseline()`, `get_baseline()`, `compare_to_baseline()` | Baseline snapshot management |
| `cache_service.py` | `get()`, `set()`, `delete()`, `invalidate_pattern()` | Redis/memory cache abstraction |
| `circuit_breaker.py` | `call()`, `is_open()`, `reset()` | Failure rate circuit breaker (half-open recovery) |
| `cost_estimator.py` | `estimate()` | Token/cost estimation per scan mode |
| `data_retention.py` | `cleanup_expired()`, `apply_retention_policy()` | Automatic data lifecycle cleanup |
| `delta_engine.py` | `compute_delta()` | New/fixed/unchanged finding diff |
| `diff_detector.py` | `detect_changes()` | Git diff detection between commits |
| `distributed_lock.py` | `acquire()`, `release()` | Cross-process locking (Redis/memory) |
| `github_webhook.py` | `handle_push()`, `handle_pull_request()`, `verify_signature()` | HMAC-verified webhook processing |
| `ingestion.py` | `ingest_paste()`, `ingest_upload()` | Basic paste/upload ingestion |
| `ingestion_v2.py` | `ingest_git_clone()`, `ingest_zip()` | Enterprise 15-stage ingestion |
| `metrics.py` | `record_scan_*()`, Prometheus counters/gauges/histograms | Metrics registry |
| `pr_comment_service.py` | `post_pr_comment()` | GitHub PR comment posting with findings summary |
| `scan_insert_service.py` | `batch_insert_findings()` | Batch DB insertion of scan results |
| `usage_aggregator.py` | `record_usage()`, `get_quota()`, `check_limit()` | Usage tracking + quota enforcement |

### Orchestration Layer (`app/orchestration/`)

| File | Key Functions | Description |
|------|-------------|-------------|
| `scan_orchestrator.py` | `execute_pipeline()` | Master 6-phase pipeline: ingest → classify → scan → analyze → report → cleanup |
| `session_manager.py` | `create_session()`, `update_state()`, `consume_queue()` | State machine (pending → scanning → analyzing → complete/failed) |
| `chunk_dispatcher.py` | `dispatch()`, `create_chunks()` | File-to-batch assignment with priority ordering |
| `parallel_controller.py` | `scan_batch()`, `collect_results()` | Concurrent worker pool with memory limits |
| `progress_tracker.py` | `update()`, `get_eta()`, `finalize()` | DB-persisted progress with weighted moving average ETA |
| `report_aggregator.py` | `aggregate()`, `generate_report()` | Finding → report with executive summary |
| `git_cloner.py` | `clone()`, `shallow_clone()` | Secure shallow clone (depth 1, blob filter, LFS skip) |
| `repo_pre_analyzer.py` | `analyze()` | Async GitHub API metadata fetch (advisory-only) |
| `zip_extractor.py` | `extract()` | Streaming 64KB ZIP extraction with slip/bomb protection |
| `zip_guard.py` | `validate()` | ZIP pre-validation (size, file count, nested archives) |
| `cleanup_service.py` | `cleanup()` | Temp directory cleanup after scan completes |
| `scan_diagnostics.py` | `start_watchdog()`, `monitor_memory()`, `detect_stall()` | Background diagnostic tasks |
| `ai_validation_queue.py` | `enqueue()`, `process_queue()` | AI validation task queue |

### Scanner Bridge (`app/scanner/`)

| File | Description |
|------|-------------|
| `rule_engine.py` | 19 pattern-based web scanner rules |
| `risk_engine.py` | Risk score calculation + letter grade (A-F) |
| `chunk_engine.py` | Semantic code splitter for large files |
| `aggregator.py` | Web scanner dedup + noise reduction |

### Queue System (`app/queue/`)

| File | Description |
|------|-------------|
| `base.py` | Abstract queue backend interface |
| `factory.py` | Queue backend factory (auto-selects Redis or memory) |
| `memory_backend.py` | In-memory `asyncio.PriorityQueue` backend |
| `redis_backend.py` | Redis-backed persistent queue |
| `dead_letter.py` | Dead-letter queue for failed tasks |

### AI Integration (`app/ai/`)

| File | Description |
|------|-------------|
| `router.py` | Complexity-based provider selection (simple → Gemma, medium → Phi-3, complex → Perplexity) |
| `confidence_engine.py` | Merges rule-based + AI confidence scores |
| `normalizer.py` | Sanitizes/validates AI JSON responses |
| `prompt_templates.py` | Prompt templates for different analysis types |
| `providers/perplexity.py` | Perplexity API integration |
| `providers/gemma.py` | Gemma local model integration |
| `providers/phi3.py` | Phi-3 local model integration |

### Core Infrastructure (`app/core/`)

| File | Description |
|------|-------------|
| `config.py` | Pydantic `BaseSettings` with 80+ fields: DB, JWT, OAuth, encryption, rate limits, scan limits, AI keys |
| `security.py` | Fernet encryption helpers: `encrypt()`, `decrypt()`, key derivation |
| `kms.py` | KMS key management abstraction |
| `logging.py` | Structured logging via structlog with JSON output |

### Database (`app/db/`)

| File | Description |
|------|-------------|
| `session.py` | Async SQLAlchemy session factory (PostgreSQL + SSL) |
| `base.py` | Declarative model base |
| `safe_model.py` | Safe column mixin (prevents SQL injection in column names) |
| `schema_validator.py` | Runtime schema validation |

### Schemas (`app/schemas/`)

| File | Models | Description |
|------|--------|-------------|
| `auth.py` | Login, Token, UserUpdate, UserResponse | Auth request/response DTOs |
| `scan.py` | ScanStart, ScanStatus, ScanResult, VulnerabilityResponse, + 8 more | 12 scan DTOs |
| `cicd.py` | Pipeline, Baseline, Delta, Timeline, Webhook, + 11 more | 16 CI/CD DTOs |

---

## Frontend — Module Reference

### API Client (`src/api/`)

#### `apiClient.ts` — Core Fetch Wrapper

| Function | Description |
|----------|-------------|
| `apiRequest<T>(path, options?)` | Core fetch wrapper with retry, timeout, token refresh, `credentials: 'include'` |
| `apiGet<T>()`, `apiPost<T>()`, `apiPut<T>()`, `apiDelete<T>()` | HTTP method shorthands |
| `onApiEvent(event, handler)` | Subscribe to cross-cutting API events (auth_expired, forbidden, rate_limited, tier_exceeded, server_error) |
| `isValidUUID(id)` | UUID v4 format validation |
| `requireValidUUID(id, label?)` | Throws `AppError` if invalid UUID |
| `safeImageUrl(url)` | Blocks `javascript:` and `data:` protocol URLs in image sources |

#### Domain API Modules

| Module | API Object | Key Methods |
|--------|-----------|-------------|
| `auth.ts` | `authApi` | `getMe()`, `logout()`, `refreshToken()`, `updateProfile()`, `getStats()` |
| `scans.ts` | `scanApi` | `start()`, `upload()`, `getStatus()`, `getResult()`, `getReport()`, `getHistory()`, `delete()`, `cancel()`, `compare()`, `getFileContent()`, `getEnrichment()`, `getExploitGraph()`, `getLearning()`, `getRemediationFix()` |
| `cicd.ts` | `cicdApi` | `listPipelines()`, `createPipeline()`, `deletePipeline()`, `connectWebhook()`, `getBaseline()`, `getTimeline()`, `getDelta()` |
| `usage.ts` | `usageApi` | `getQuota()`, `getCurrent()`, `getCostEstimate()`, `getTiers()` |
| `compliance.ts` | `complianceApi` | `getStatus()`, `getAuditLog()`, `verifyAuditChain()`, `gdprDelete()`, `gdprExport()` |
| `metrics.ts` | `metricsApi` | `healthLive()`, `healthReady()`, `healthDeep()`, `getPrometheusMetrics()`, `getSystemHealth()` |

### State Stores (`src/store/`)

#### `authStore.ts` — Auth + RBAC

| Property/Method | Description |
|----------------|-------------|
| `user`, `isAuthenticated`, `repos` | State |
| `checkAuth()` | Verify session with backend |
| `logout()` | Clear session + cookies |
| `fetchRepos()` | Fetch user's GitHub repositories |
| `hasRole(role)`, `isAdmin()`, `isAuditor()` | Role checks |
| `canManageUsers()`, `canCreateScans()`, `canDeleteScans()`, `canReadAudit()`, `canReadCompliance()` | Permission checks |

#### `scanStore.ts` — Scan Lifecycle

| Property/Method | Description |
|----------------|-------------|
| `files`, `config`, `progress`, `result`, `report`, `exploitGraph` | State |
| `addFile()`, `removeFile()`, `clearFiles()` | File management |
| `setConfig()`, `setCategoryConfig()` | Configuration |
| `startPasteScan()`, `startUploadScan()`, `startGitHubScan()` | Scan initiation |
| `pollScanStatus()` | Real-time polling (2s interval) |
| `fetchResult()`, `fetchReport()`, `fetchExploitGraph()`, `fetchEnrichment()` | Data fetching |
| `cancelScan()`, `cleanup()` | Cleanup |

#### `historyStore.ts` — Scan History

| Method | Description |
|--------|-------------|
| `fetchHistory()` | Load paginated scan history |
| `removeScan(id)` | Delete scan from history |

### Type Definitions (`src/types/security.ts`)

| Type/Interface | Description |
|----------------|-------------|
| `SeverityLevel`, `VulnStatus`, `ExposureLevel` | Core union types |
| `RemediationFix` | Secure fix with vulnerable_code, secure_fix, explanation, confidence |
| `DeveloperExplanation` | Learning content (12 fields) |
| `ExploitChain`, `ExploitChainLeg` | Attack chain with risk multiplier |
| `AttackGraphNode`, `AttackGraphEdge`, `AttackPath`, `ExploitGraph` | Attack graph model |
| `TaintSource`, `TaintSink`, `TaintPropagation`, `TaintChain` | Dataflow taint types |
| `ConfidenceCalibration`, `ClusteringInfo` | Analysis metadata |
| `EnrichedVulnerability` | Extended vulnerability (30+ fields) |
| `ScanReportData`, `EnrichedScanResult` | Report/result aggregates |

### Utilities (`src/lib/`)

| File | Functions | Description |
|------|----------|-------------|
| `errors.ts` | `parseApiError(res)`, `parseNetworkError(err)` | HTTP error parsing into `AppError` |
| `exportReport.ts` | `exportAsJSON(result)`, `exportAsCSV(result)` | Downloadable report generation |
| `api.ts` | `ApiClient` class, `api` singleton | Legacy HTTP client |

### Pages (`src/app/`)

| Route | Component | Auth | Description |
|-------|----------|:----:|-------------|
| `/` | `LandingPage` | No | Marketing: hero, features, plans |
| `/login` | `LoginPage` | No | OAuth login (Google/GitHub) |
| `/auth/callback` | `AuthCallbackPage` | No | OAuth callback — receives JWT, sets cookies |
| `/dashboard` | `DashboardPage` | Yes | Stats cards, score trend, recent scans, usage |
| `/scan` | `ScanPage` | Yes | Paste/upload/zip/github scan input + config |
| `/results` | `ResultsPage` | Yes | Charts, executive summary, vulnerability table, detail panel, code viewer |
| `/history` | `HistoryPage` | Yes | Scan history with score trend LineChart |
| `/cicd` | `CicdPage` | Yes | Pipeline management, baseline, risk timeline |
| `/compliance` | `CompliancePage` | Admin/Auditor | SOC2 controls, audit log, GDPR |
| `/admin` | `AdminPage` | Admin | System health, usage overview |
| `/settings` | `SettingsPage` | Yes | Profile editing, stats |
| `/exploit-graph` | `ExploitGraphPage` | Yes | SVG attack graph with path highlighting |

### Components (`src/components/`)

#### Layout Components

| Component | Props | Description |
|-----------|-------|-------------|
| `AppShell` | `{ children }` | Page shell with Header + max-width main |
| `Header` | — | Sticky nav with logo, RBAC-gated nav links, user menu |
| `ClientProviders` | `{ children }` | Provider wrapper + ApiEventInterceptor + DevTools disable |

#### Auth Components

| Component | Props | Description |
|-----------|-------|-------------|
| `AuthGuard` | `{ children, requiredRole?, requiredPermission? }` | Protected page wrapper with role gating |
| `AuthModal` | `{ isOpen, onClose }` | Popup for unauthenticated scan attempts |
| `ApiEventInterceptor` | — | Global listener for 401/403/429/5xx with toast notifications |
| `LogoutModal` | `{ isOpen, onClose }` | Confirmation dialog before sign-out |
| `RepoSelector` | `{ isOpen, onClose, onSelect }` | GitHub repo picker with search, language/stars |

#### UI Components

| Component | Props | Description |
|-----------|-------|-------------|
| `Badge` | `{ variant?, children }` | Severity-colored badge (critical/high/medium/low/info) |
| `EmptyState` | `{ icon?, title, description, action? }` | Empty content placeholder |
| `Modal` | `{ isOpen, onClose, title?, children, maxWidth? }` | Overlay modal (ESC close, backdrop click) |
| `ProgressBar` | `{ value, max?, label?, showPercent? }` | Animated progress bar |
| `Skeleton` | `{ className?, count? }` | Loading skeleton (Pulse, Text, Card, Table, Dashboard variants) |
| `Tabs` | `{ items, activeTab, onChange }` | Horizontal tab bar |

#### Scan Components

| Component | Props | Description |
|-----------|-------|-------------|
| `CodePasteEditor` | `{ onCodeChange }` | Code editor with language selector, line numbers |
| `FileUploader` | `{ multiple?, acceptZip?, onFilesSelected, onRawFiles? }` | Drag-and-drop uploader with validation |
| `ProgressTracker` | `{ onComplete }` | Real-time progress with phase steps, stats grid, cancel |
| `ScanConfigPanel` | — | Depth selector, category toggles, AI toggles |
| `UsageSummaryCard` | — | Current usage vs limits display |
| `CostEstimateCard` | `{ fileCount, totalSizeBytes, scanMode }` | Pre-scan cost estimation |

#### Results Components

| Component | Props | Description |
|-----------|-------|-------------|
| `ExecutiveSummary` | `{ result }` | Score ring, grade badge, confidence |
| `ChartsSection` | `{ result }` | Severity PieChart + type BarChart |
| `RepoRiskIntelligence` | `{ result }` | Risk insights, priority fixes |
| `VulnerabilityTable` | `{ vulnerabilities, onViewDetails, onViewCode? }` | Sortable/filterable/paginated (50/pg) table |
| `VulnerabilityDetailPanel` | `{ vulnerability, isOpen, onClose, scanId, onViewCode? }` | Tabbed modal (Overview/Fix/Learning/Context) with lazy enrichment |
| `VulnerabilityCodeViewer` | `{ isOpen, onClose, scanId, fileName, detectionId?, fallbackLine? }` | Source code viewer with line highlighting |
| `VulnerabilityModal` | `{ vulnerability, isOpen, onClose }` | Simple finding detail modal |
| `ExploitChainGraph` | `{ vulnerabilities, onSelectVulnerability? }` | Exploit chain visualization |
| `SecureFixPanel` | `{ vulnerability, remediationFix }` | Side-by-side vulnerable/secure code |
| `DeveloperLearning` | `{ explanation, vulnerabilityType, severity }` | Security learning panel |

#### CI/CD Components

| Component | Props | Description |
|-----------|-------|-------------|
| `ConnectPipelineModal` | `{ isOpen, onClose, onCreated }` | Pipeline creation wizard |
| `PipelineDetail` | `{ pipeline, onBack, onDelete }` | Baseline, delta, risk timeline, webhook |
| `PipelineList` | `{ pipelines, loading, onSelect, onDelete }` | Pipeline listing with status badges |

#### Landing Components

| Component | Description |
|-----------|-------------|
| `PlansSection` | Tier comparison cards (Free/Pro/Enterprise) |

---

## VS Code Extension — SecureAI Agent

A VS Code extension (`secureai-agent-extension/`) that watches `secureai-report.json` and renders animated pixel-agent scenes reflecting scan lifecycle.

### Architecture

```
FileWatcher ──> EventBridge ──> WebviewProvider
  (watches         (translates       (Canvas 2D
   report.json)     findings →         pixel-agent
                    animation          animation)
                    stages)
```

### Source Files

#### `src/extension.ts` — Entry Point

| Function | Description |
|----------|-------------|
| `activate(context)` | Registers `FileWatcher` + `WebviewProvider`, sets up VS Code OutputChannel |
| `deactivate()` | Cleanup |

#### `src/fileWatcher.ts` — Report Watcher

| Class/Method | Description |
|-------------|-------------|
| `FileWatcher` class | Watches `secureai-report.json` via `vscode.FileSystemWatcher` |
| `constructor(eventBridge)` | Initializes watcher with dedup timestamp check |
| `start()` | Begins watching; fires `onScanStart`/`onScanComplete` |
| `dispose()` | Cleans up watchers |

#### `src/eventBridge.ts` — Event Translation

| Class/Method | Description |
|-------------|-------------|
| `EventBridge` class | Translates report JSON into timed animation stages |
| `onScanStart()` | Triggers scanning animation |
| `onScanComplete(report)` | Parses findings, schedules stage sequence (walk → scan → analyze → celebrate/alert) |
| `dispose()` | Cancels all timers via `sequenceTimers[]` array |

#### `src/webviewProvider.ts` — Pixel Animation

| Class/Method | Description |
|-------------|-------------|
| `SecureAIWebviewProvider` class | Implements `vscode.WebviewViewProvider` |
| `resolveWebviewView()` | Creates webview with Canvas 2D scene, CSP-secured HTML |
| `updateStage(stage)` | Posts stage message to webview for animation |
| Canvas scene | 24×24 pixel character with walk cycle, scan pulse, celebrate/alert animations |

### Build and Test

```bash
cd secureai-agent-extension
npm install
node esbuild.js                    # Build → dist/extension.js
npx vsce package                   # Package → secureai-agent-1.0.0.vsix
node test/integration-test.js      # 57 tests across 8 categories
```

---

## Enterprise Repository Ingestion

15-stage pipeline for enterprise repositories (1GB repos, 50k+ files, monorepos, ZIP archives).

### Pipeline Stages

```
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│  1. GitHub    │──>│  2. Optimized │──>│  3. Streaming │──>│  4. Post-Clone│
│  Pre-Analyzer │   │  Git Clone    │   │  Clone Handle │   │  Filtering    │
│  (advisory)   │   │  (shallow,    │   │  (async wait, │   │  (node_modules│
│  httpx async  │   │  blob filter) │   │  120s timeout)│   │  vendor, dist)│
└──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
        │                                                         │
        v                                                         v
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│  8. Scan Task │<──│  7. Language   │<──│  6. File      │<──│  5. Size      │
│  Generation   │   │  Detection &  │   │  Discovery    │   │  Guard        │
│  (batch       │   │  Priority     │   │  Engine       │   │  (500MB       │
│  dispatch)    │   │  (sec=0,cfg=1)│   │  (streaming)  │   │  extracted)   │
└──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
        │
        v
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│  9. Monorepo  │──>│ 10. Progress  │──>│ 11. Freeze    │──>│ 12. Stage-    │
│  Safety       │   │  Tracking     │   │  Prevention   │   │  Level        │
│  (apps/pkgs/  │   │  (DB-persist, │   │  (clone tmout,│   │  Observability│
│  services)    │   │  ETA calc)    │   │  file timeout)│   │  (structured) │
└──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
        │
        v
┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│ 13. Failure   │──>│ 14. Security  │──>│ 15. Pipeline  │
│  Recovery     │   │  Hardening    │   │  Integration  │
│  (per-stage   │   │  (zip-slip,   │   │  (orchestrator│
│  try/except)  │   │  path trav.)  │   │  wiring)      │
└──────────────┘   └──────────────┘   └──────────────┘
```

### Stage Details

| # | Stage | Component | Description |
|---|-------|-----------|-------------|
| 1 | Pre-Analyzer | `repo_pre_analyzer.py` | Async GitHub API metadata (size, file count, large files). Advisory-only — never blocks clone. |
| 2 | Git Clone | `git_cloner.py` | `--depth 1 --single-branch --no-tags --filter=blob:none --recurse-submodules=no`, LFS skip |
| 3 | Clone Handle | `git_cloner.py` | `asyncio.wait_for` with 120s timeout. Streaming subprocess — no memory load. |
| 4 | Post-Clone Filter | `ingestion_v2.py` | Removes node_modules, vendor, dist, build, target, __pycache__, .git at root + 1 level |
| 5 | Size Guard | `ingestion_v2.py` | 500MB hard limit on extracted content via `asyncio.to_thread` |
| 6 | File Discovery | `ingestion_v2.py` | Streaming `os.scandir` walk — yields files incrementally |
| 7 | Language Detection | `ingestion_v2.py` | 3-tier priority: P0 (security-critical), P1 (config), P2 (normal source) |
| 8 | Scan Task Gen | `scan_orchestrator.py` | Fan-out to ChunkDispatcher → ParallelScanController |
| 9 | Monorepo Safety | `ingestion_v2.py` | Detects apps/services/packages/modules/libs/projects directories |
| 10 | Progress Tracking | `progress_tracker.py` | DB-persisted with weighted moving average ETA |
| 11 | Freeze Prevention | Multiple | Clone timeout (120s), per-file timeout (10s), memory hard-limit abort |
| 12 | Observability | `scan_orchestrator.py` | Structured prefixes: `[PRECHECK]`, `[CLONE]`, `[FILTER]`, `[SCAN]` |
| 13 | Failure Recovery | `scan_orchestrator.py` | Advisory vs fatal classification per stage |
| 14 | Security Hardening | `zip_extractor.py` | ZIP slip protection, bomb detection, streaming 64KB extraction |
| 15 | Pipeline Integration | `scan_orchestrator.py` | Full wiring: precheck → clone → filter → scan |

### Ingestion Limits

| Parameter | Value |
|-----------|-------|
| Max repository size | 1,024 MB (1 GB) |
| Max files per scan | 20,000 |
| Clone timeout | 120 seconds |
| Max extracted ZIP size | 200 MB |
| Max files in ZIP | 20,000 |
| Post-clone size guard | 500 MB |
| Per-file size limit | 1 MB |
| Per-file scan timeout | 10 seconds |
| Max request body | 512 MB |
| Pre-check API timeout | 15 seconds |

---

## Pipeline Observability and Diagnostics

### Structured Stage Logging

Every pipeline stage emits structured before/after log entries:

```
[scan abc-123] Phase START: ingestion (0.0s elapsed)
[scan abc-123] [PRECHECK] repo=org/repo size=45.2MB languages=['Python','JavaScript']
[scan abc-123] [CLONE] completed files=3420 temp_dir=/tmp/scan/abc-123
[scan abc-123] [FILTER] removed node_modules (154MB)
[scan abc-123] Phase END: ingestion (duration: 12.3s, files=3420)
[scan abc-123] Phase START: scanning (2890 files, 13.4s elapsed)
[scan abc-123] progress 50% — 1445/2890 files, 31 findings
[scan abc-123] Phase END: scanning (duration: 11.8s, findings=67)
```

### Error Classification

| Stage | Classification | On Failure |
|-------|---------------|------------|
| Pre-check | Advisory | Log + continue |
| Clone | **Fatal** | Log exception + FAILED |
| Post-clone filter | Advisory | Log + continue |
| Size guard | **Fatal** | Log exception + FAILED |
| Monorepo detection | Advisory | Log + continue |
| Classification | **Fatal** | Log exception + FAILED |
| ZIP extraction | **Fatal** | Log exception + FAILED |

### Prometheus Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `active_scans` | Gauge | Currently running scans |
| `scans_started_total` | Counter | Scans initiated (by mode, source, tier) |
| `scans_completed_total` | Counter | Scans finished (by status) |
| `scan_duration_seconds` | Histogram | End-to-end pipeline duration |
| `vulnerabilities_found_total` | Counter | Findings by severity |

---

## Detection Pipeline Architecture

### 12-Stage Pipeline

```
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│  1. File      │──>│  2. Parallel  │──>│  3. Finding   │──>│  4. Rule      │
│  Classifica-  │   │  Regex Scan   │   │  Reconstruct  │   │  Intelligence │
│  tion (38     │   │  (1,014       │   │  (EngineFin-  │   │  (7 capabil-  │
│  languages)   │   │  rules)       │   │  ding objects) │   │  ities)       │
└──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
        │                                                         │
        v                                                         v
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│  8. Severity  │<──│  7. Exploit   │<──│  6. Dedup     │<──│  5. Clustering│
│  Normaliza-   │   │  Chain Detec- │   │  (semantic +  │   │  + Confidence │
│  tion + CVSS  │   │  tion (6      │   │  exact +      │   │  Calibration  │
│               │   │  chain types) │   │  overlap)     │   │               │
└──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
        │
        v
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│  9. LOC Risk  │──>│ 10. Report   │──>│ 11. AI Valid- │──>│ 12. Final     │
│  Density      │   │  Aggregation  │   │  ation (opt)  │   │  Output       │
│  Scoring      │   │  + Executive  │   │  Perplexity/  │   │  RuleFinding  │
│               │   │  Summary      │   │  Phi-3/Gemma  │   │  List         │
└──────────────┘   └──────────────┘   └──────────────┘   └──────────────┘
```

### Repository Risk Scoring

| Metric | Formula | Description |
|--------|---------|-------------|
| `repository_loc` | Sum of non-blank non-comment lines | Logical lines of code |
| `risk_density` | Sum(severity_weight x confidence/100) / LOC | Weighted risk per line |
| `normalized_security_score` | 100 x e^(-4000 x risk_density) | Exponential decay (0-100) |
| `findings_per_kloc` | total_findings / (LOC / 1000) | Density per KLOC |

---

## Rule Coverage and Intelligence

### Coverage Summary

| Category | Rules | Description |
|----------|------:|-------------|
| Injection | 218 | SQL, NoSQL, LDAP, XPath, GraphQL, SSTI, CRLF |
| Authentication | 178 | JWT, OAuth, SAML, IDOR, session, business logic |
| DevOps | 134 | K8s, Docker, Terraform, CI/CD, cloud, supply chain |
| Cryptography | 104 | Weak algorithms, hardcoded keys, TLS misconfig |
| Framework Misuse | 87 | Django, Flask, Spring, Express, Rails, Laravel |
| Deserialization | 58 | Pickle, YAML, Java/PHP/.NET native |
| RCE | 51 | eval/exec, process injection |
| Secrets | 50 | API keys, passwords, tokens, private keys |
| Path Traversal | 47 | Directory traversal, ZIP slip, symlink |
| XSS | 47 | Reflected, stored, DOM-based |
| SSRF | 40 | SSRF, cloud metadata, DNS rebinding |
| **Total** | **1,014** | **38 languages** |

### Supported Languages

Python, JavaScript, TypeScript, Java, Go, Ruby, PHP, C#, C++, Swift, Kotlin, Rust, SQL, Shell, YAML, Dockerfile + 22 additional variants.

### Rule Intelligence (7 Capabilities)

| # | Capability | Description |
|---|-----------|-------------|
| 1 | Detection Layer Correlation | Layer-2 findings corroborated by same-file rules get confidence boost |
| 2 | Attack Surface Classification | API vs internal vs mobile — adjusts risk exposure |
| 3 | Anti-Pattern Suppression | Line-level anti-pattern matching near findings |
| 4 | Related Rule Correlation | Nearby related-rule findings boost each other |
| 5 | Privilege Context Analysis | Flags admin/root/elevated privilege contexts |
| 6 | Multi-Function Chain Matching | Detects cross-function vulnerability chains |
| 7 | Business Impact Assessment | Flags financial, data exposure, compliance findings |

### Logic Detectors (4 + 6)

| ID | Detector | Description |
|----|----------|-------------|
| MT-001/009 | Multi-tenant isolation | Missing tenant checks in shared resources |
| IDOR-001 | Insecure direct object reference | Missing ownership validation |
| PRIV-001 | Privilege escalation | Role checks bypassed or missing |
| LOGIC-RACE-001 | Async race conditions | Shared mutable state across async boundaries |
| LOGIC-TIMING-001 | Timing attacks | Non-constant-time comparisons in auth |
| LOGIC-SUPPLY-001/002/003 | Supply chain | Dependency confusion risks |
| LOGIC-SUPPLY-004 | Build scripts | Dangerous npm lifecycle scripts |
| LOGIC-RACE-002 | Rate limit race | Non-atomic cache get/set patterns |

---

## Exploit-Chain Detection

10 predefined multi-stage attack chains. When all legs are present in the same file, a synthetic critical-severity finding is emitted:

| Chain | Legs | Scenario |
|-------|------|----------|
| `auth_bypass_rce` | Auth bypass + Code injection | JWT bypass enables RCE |
| `tenant_escape_export` | Tenant flaw + Data export | Cross-tenant data exfiltration |
| `deser_upload_chain` | File upload + Deserialization | Uploaded file triggers unsafe deser |
| `idor_data_leak` | IDOR + Data export | Direct object access enables download |
| `ssrf_cloud_metadata` | SSRF + Cloud metadata | SSRF reaches cloud metadata |
| `sqli_priv_escalation` | SQLi + Privilege escalation | SQLi modifies roles |
| `auth_sqli_db_takeover` | Auth bypass + SQLi | Full database takeover |
| `upload_deser_rce` | Upload + Deserialization | Uploaded file → RCE |
| `ssrf_cloud_cred_theft` | SSRF + Cloud metadata | Steals IAM credentials |
| `cicd_secret_exfil` | CI/CD injection + Secrets | Pipeline injection + secret exfiltration |

---

## Noise Reduction and Accuracy

### Multi-Layer Noise Reduction

| Layer | Mechanism |
|-------|-----------|
| Vulnerability Clustering | Groups findings by file + family within ±25 lines (max cluster 50) |
| Confidence Auto-Calibration | `base + min(signals×5, 15) + min(corr×7, 20)` |
| Semantic Dedup | Merges same-family findings in overlapping regions |
| High-Density Attenuation | Files with >30 findings get confidence penalty |
| Exploit-Chain Scaling | Diminishing returns on repeated chain findings |
| Context-Aware Suppression | Route/DB/tenant signal validation |
| Anti-Pattern Suppression | Literal substring matching against safe patterns |

### Context-Aware Confidence Caps

| Level | Cap | Criteria |
|-------|-----|----------|
| `KEYWORD_ONLY` | 30 | Pattern match with no context |
| `KEYWORD_ROUTE` | 55 | Match in route handler, no DB |
| `ROUTE_QUERY` | 70 | Match + route + DB, no bypass evidence |
| `FULL_CONTEXT` | 100 | All context signals present |

### Accuracy Progression

| Iteration | Findings | Precision |
|-----------|----------|----------|
| Baseline (keyword-only) | 246 | ~4% |
| After context-aware detection | 25 | 44% |
| After surgical rule improvements | 13 | **84.6%** |

---

## Production Hardening

| Fix | Component | Description |
|-----|-----------|-------------|
| Crash-safe orchestrator | `scan_orchestrator.py` | Per-stage try/except with advisory vs fatal classification |
| PendingRollbackError recovery | `scan_orchestrator.py` | SQLAlchemy session rollback handling |
| YAML timeout protection | `detection_engine.py` | C-level regex timeout prevents catastrophic backtracking |
| ZIP bomb detection | `zip_extractor.py` | Compression ratio monitoring during streaming extraction |
| ZIP slip protection | `zip_extractor.py` | Path traversal validation on every extracted file |
| Binary file detection | `ingestion.py` | NULL-byte heuristic on first 8KB |
| Memory-limit abort | `parallel_controller.py` | Hard-stop when worker memory exceeds threshold |
| Pipeline timeout | `scan_orchestrator.py` | `asyncio.wait_for` with `WORKER_TASK_TIMEOUT` |
| Streaming upload | `scans.py` | 256KB chunked streaming |
| Advisory pre-check | `repo_pre_analyzer.py` | GitHub API failures never block clone |

---

## API Reference

### Authentication

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/auth/google` | Google OAuth redirect |
| `GET` | `/auth/github` | GitHub OAuth redirect |
| `GET` | `/api/v1/auth/me` | Current user profile |
| `POST` | `/api/v1/auth/refresh` | Refresh access token |
| `POST` | `/api/v1/auth/logout` | Revoke tokens + clear cookies |
| `PUT` | `/api/v1/auth/user/update` | Update display name |
| `GET` | `/api/v1/auth/user/stats` | Account statistics |

### Scanning

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/scan/start` | Start a new scan |
| `POST` | `/api/v1/scan/upload` | Upload files (256KB chunked) |
| `GET` | `/api/v1/scan/{id}/status` | Scan progress |
| `GET` | `/api/v1/scan/{id}/result` | Scan results |
| `GET` | `/api/v1/scan/{id}/report` | Structured report |
| `POST` | `/api/v1/scan/compare` | Compare two scans |
| `GET` | `/api/v1/scan/history` | Scan history |
| `DELETE` | `/api/v1/scan/{id}` | Delete scan |
| `POST` | `/api/v1/scan/{id}/cancel` | Cancel running scan |
| `GET` | `/api/v1/scan/{id}/enrichment` | Vulnerability enrichment |
| `GET` | `/api/v1/scan/{id}/exploit-graph` | Attack graph data |
| `GET` | `/api/v1/scan/{id}/file-content` | Source code viewer |

### CI/CD

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/cicd/pipelines` | Create pipeline |
| `GET` | `/api/v1/cicd/pipelines` | List pipelines |
| `DELETE` | `/api/v1/cicd/pipelines/{id}` | Delete pipeline |
| `POST` | `/api/v1/cicd/pipelines/{id}/connect` | Connect webhook |
| `GET` | `/api/v1/cicd/baselines/{repo}` | Get baseline |
| `GET` | `/api/v1/cicd/timeline/{repo}` | Risk score timeline |
| `GET` | `/api/v1/cicd/delta/{scan_id}` | Delta report |

### Compliance

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/compliance/status` | SOC2 readiness |
| `GET` | `/api/v1/compliance/audit-log` | Audit log query |
| `POST` | `/api/v1/compliance/audit-verify` | Hash-chain integrity |
| `POST` | `/api/v1/compliance/gdpr/delete-my-data` | GDPR erasure |
| `GET` | `/api/v1/compliance/gdpr/export-my-data` | GDPR export |

### Health and Metrics

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Liveness probe |
| `GET` | `/health/ready` | Readiness probe |
| `GET` | `/health/deep` | Deep dependency check |
| `GET` | `/metrics` | Prometheus metrics |

---

## Security Posture

### Authentication

- **OAuth 2.0 server-side flow**: Google and GitHub (code exchange on backend)
- **httpOnly cookies**: JWT access (30min) and refresh (7 days) tokens — never exposed to JavaScript
- **Token revocation**: JTI-based blacklist in database
- **No localStorage tokens**: Tokens never stored client-side

### Frontend Security

| Control | Implementation |
|---------|---------------|
| CSP | Environment-aware Content-Security-Policy |
| XSS prevention | `safeImageUrl()` blocks `javascript:` and `data:` protocols |
| File upload | `.env` files blocked |
| API errors | Global interceptor prevents infinite redirect loops |
| Memory safety | `AbortController` patterns in all async `useEffect` hooks |
| DevTools | Disabled in production builds |
| ESLint | `no-eval`, `no-implied-eval`, `no-new-func`, `no-script-url` enforced |

### Backend Security

| Control | Implementation |
|---------|---------------|
| Rate limiting | SlowAPI per endpoint + tier limits |
| Encryption | Fernet (AES-128-CBC + HMAC) for sensitive data |
| Webhook auth | HMAC-SHA256 signature verification |
| Multi-tenant | Row-level security, per-user resource isolation |
| Abuse detection | Pattern-based abuse detector middleware |
| Saturation guard | CPU/memory back-pressure with request rejection |
| Hash-chain audit | SHA256 hash chain for audit log tamper detection |

---

## Deployment

### Docker

```bash
cd backend
docker build -t secureai-analyzer .
docker run -p 5000:8000 --env-file .env secureai-analyzer
```

Multi-stage Dockerfile: Python 3.12-slim, non-root `appuser`, tini PID 1, read-only filesystem, health check.

### Docker Compose

```bash
docker-compose up -d
```

Resource limits: 2 CPU / 2GB memory. Security: `no-new-privileges`, `read_only`, tmpfs for `/tmp`.

### Kubernetes

```bash
cd backend/k8s/helm
helm install secureai .
```

Includes Helm chart templates and Grafana monitoring dashboards.

---

## Testing

### Backend Tests

```bash
cd backend
python -m pytest tests/ -v
```

- 58+ integration tests covering CI/CD lifecycle, scan pipeline, API endpoints

### Rule Tests

```bash
cd backend/rule-tests
python run_tests.py
```

- Per-category test suites: auth, crypto, deserialization, devops, injection, path_traversal, rce, secrets, ssrf, xss
- Validates rule patterns against known vulnerable + safe code samples

### VS Code Extension Tests

```bash
cd secureai-agent-extension
node test/integration-test.js
```

- 57 tests across 8 categories: report parsing, summary extraction, stage timing, timestamp dedup, real report parsing, manifest validation, built output, CSP security

---

## CI/CD Pipeline

GitHub Actions workflow (`.github/workflows/deploy.yml`):

```
Test → Migrate → Deploy
```

| Job | Description |
|-----|-------------|
| **test** | Install deps, syntax-check migrations, run pytest |
| **migrate** | Run Alembic migrations against production DB, verify schema at head |
| **deploy** | Build Docker image, push to registry, deploy |

Migration failure blocks deployment. Supports `workflow_dispatch` with `skip_deploy` option for migration-only runs.

---

## License

MIT
