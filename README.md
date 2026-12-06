# MalGuard AI

**Static malware triage, explainable risk analysis, and threat-investigation workspace.**

MalGuard is a self-hosted application for examining suspicious files, collecting static evidence, evaluating risk, and helping analysts investigate related indicators and samples. It combines format-aware analyzers, an evidence-driven model registry, a rule-based risk engine, a REST API, and a web console in one application.

> **Project status: pre-release.** MalGuard is an active engineering and research project, not a certified antivirus product or a production-ready malware sandbox. Read the [security limitations](docs/deployment/SECURITY_LIMITATIONS.md) and [execution-isolation notes](docs/security/EXECUTION_ISOLATION.md) before using it with untrusted samples or exposing it to a network.

---

## What MalGuard is designed to do

MalGuard focuses on the static-triage stage of malware analysis:

- Identify the actual file family from its content and structure rather than trusting the supplied filename extension.
- Extract format-specific metadata and suspicious static indicators without intentionally executing the uploaded sample.
- Combine observed static findings with a machine-learning result only when a compatible, evidence-backed model is eligible to score that file.
- Explain the basis of a result through risk findings, feature information, provenance, and explicit refusal or inconclusive states.
- Preserve analysis records and reports so analysts can review previous work, group evidence into cases, and investigate relationships between indicators.

It is **not** intended to replace endpoint protection, reverse engineering, dynamic detonation, or a separately isolated malware-analysis environment.

## Core capabilities

### 1. Content-aware file intake

The upload pipeline uses signatures and structural checks to classify files. Extensions are useful hints, but they do not override contradictory or missing file content. For example, a generic ZIP renamed as **.apk** is not automatically treated as an Android package.

The application recognizes these file families:

| Family | Examples | Analysis focus |
| --- | --- | --- |
| Windows PE | EXE, DLL and related PE files | Headers, sections, imports, resources, signatures, metadata and PE subtype |
| Android APK | APK packages | Package structure, permissions, components, intents and static indicators |
| PDF | PDF documents | Document structure, actions, embedded objects and suspicious features |
| Linux ELF | ELF executables and shared objects | ELF headers, sections, symbols and static metadata |
| macOS Mach-O | Mach-O binaries | Mach-O headers and load-command structure |
| Scripts | Supported script formats | Lexical, pattern, command and obfuscation indicators |
| Archives | ZIP, RAR, 7z, TAR and GZIP | Container metadata and bounded member inspection |
| Office Open XML | DOCX, DOCM, XLSX, XLSM, PPTX and related packages | Package structure, relationships, macros and document-specific indicators |
| Legacy Office | DOC, XLS, PPT and related OLE/CFB documents | Compound-file and document structure |
| Windows Installer | MSI | Installer database structure and cross-table consistency |

A recognized file family does not imply that every model can score it. Static analyzer coverage and ML capability are separate contracts; see [feature coverage](docs/ml/FEATURE_COVERAGE_MATRIX.md) and the [model compatibility matrix](docs/ml/MODEL_COMPATIBILITY_MATRIX.md).

### 2. Static analysis and risk assessment

Each analyzer extracts features appropriate to its format. The shared risk engine evaluates observed indicators and produces a risk score, a risk level, and a structured breakdown of contributing findings.

The result model deliberately separates:

- **Analysis status** — queued, processing, completed, or failed.
- **Risk level** — low, medium, high, critical, or inconclusive.
- **System verdict** — malicious, benign, inconclusive, or failed.
- **ML result** — the model, version, route, and explanation metadata when a compatible prediction exists.

An absent prediction is not treated as a benign verdict. If a format or subtype has no eligible model, MalGuard can retain its static findings while recording that ML classification was unavailable or inconclusive. A parser or worker failure is not presented as a clean result.

### 3. Evidence-governed machine learning

MalGuard includes model adapters and infrastructure for algorithms such as XGBoost, LightGBM, Random Forest, logistic regression, and SVM. The serving path does not select a model merely because its filename, feature-vector length, or headline metric looks suitable.

Model records are checked against explicit feature schemas, file-format compatibility, PE subtype capability, artifact integrity, evaluation evidence, and deployment state. The capability system keeps three questions distinct:

1. What data and formats was the model trained on?
2. What formats and subtypes were actually evaluated?
3. What is the model currently allowed to score?

Selection and activation are separate decisions. An experimental or inactive candidate cannot become a production verdict source just because it is discoverable in the model directory.

**Current capability snapshot:** the repository's [model capability inventory](docs/ml/ML_CAPABILITY_AND_ROUTING.md) records XGBoost v1.0 as active for APK and PDF, with per-format measurements for those formats. The Win32 candidate is experimental and inactive; it is validated for Win32 only and is not an active production verdict model. LightGBM and Random Forest are also listed as inactive in that inventory. Check the runtime capability and model-selection APIs for the exact artifacts installed in a particular deployment.

The score and model output should not be read as a calibrated probability of maliciousness. Probability calibration has not been established for the shipped XGBoost family. MalGuard also distinguishes a real per-file explanation from global model feature importance; it does not invent local SHAP values when none were computed.

Further reading: [capability and routing](docs/ml/ML_CAPABILITY_AND_ROUTING.md), [feature schemas](docs/ml/FEATURE_SCHEMA_SPECIFICATION.md), [metric provenance](docs/ml/METRIC_PROVENANCE.md), and [training-entrypoint safety](docs/ml/TRAINING_ENTRYPOINT_SAFETY.md).

### 4. Security-intelligence and investigation workflows

Alongside file triage, the application contains a set of analyst-oriented workflows:

- **YARA:** scan files, manage rules and rule versions, and test rules against configured fixture sets.
- **IOC extraction:** identify supported indicators such as hashes, IP addresses, domains, and URLs. Extracted indicators are not automatically contacted.
- **Threat-intelligence lookup:** optional MISP-backed lookups when the integration is configured.
- **MITRE ATT&CK:** map observed evidence to declared technique mappings and review coverage and gaps. Observed evidence is not proof of complete technique coverage.
- **STIX 2.1:** import and export structured threat-intelligence bundles, with validation and export sanitization.
- **CAPA:** run static capability analysis where the capability and dependencies are available.
- **Threat graph and pivoting:** discover relationships between indicators, samples, analyses, and investigation cases.
- **Cases and attribution:** group analyses, preserve notes and timelines, review attribution results, and export case evidence.
- **Watchlists, alerts, rescans, and analyst feedback:** support follow-up and review workflows around stored analysis evidence.

Some intelligence features depend on local datasets, rule sets, or external services. Their availability is reported by the application; an unavailable integration should not be interpreted as a negative finding.

## How an analysis works

The main upload-to-result path is designed to keep parsing work away from the FastAPI event loop:

~~~mermaid
flowchart TD
    A["Analyst uploads a file"] --> B["Bounded upload admission"]
    B --> C["Content and structure validation"]
    C --> D["SHA-256 and safe server-side storage"]
    D --> E["Bounded analysis queue"]
    E --> F["Supervised worker process"]
    F --> G["Format-specific static feature extraction"]
    G --> H["Central inference and capability checks"]
    H --> I["Risk engine and explanation"]
    I --> J["Database and report persistence"]
    J --> K["API and analyst console"]
~~~

In more detail:

1. Upload bodies are limited while they are being received; a client cannot bypass the configured size ceiling by omitting or falsifying Content-Length.
2. The detector validates the file family using content signatures and structural checks.
3. The file is stored under a server-generated, hash-prefixed name. The original client filename is not used as a filesystem path.
4. Admission control reserves capacity in a bounded worker pool. When the queue is full, the request is rejected instead of allowing an unbounded backlog.
5. A supervised Python worker extracts static features and returns a bounded result to the API process.
6. The central inference service checks the model registry, schema, compatibility, capability evidence, and activation state before requesting a prediction.
7. The risk engine combines measured static findings with an eligible model signal, then the result and supporting records are persisted.

The worker reports stages rather than invented percentage progress. Deadlines, worker memory observations, process-tree termination, archive-depth limits, entry limits, decompression limits, and inspection time budgets help contain resource exhaustion.

See the [verified detection-pipeline walkthrough](docs/architecture/DETECTION_PIPELINE_AUDIT.md) and [worker architecture](docs/architecture/WORKER_ARCHITECTURE.md).

## Analyst console and API

The React and TypeScript console is served by the same FastAPI application. It provides pages for the dashboard, uploads, analysis details, history, reports, model capabilities, threat intelligence, ATT&CK coverage, attribution, and supporting analyst workflows. The older server-rendered Jinja dashboard remains available as a compatibility path.

The versioned API is grouped around these areas:

| API area | Purpose |
| --- | --- |
| /api/v1/analyze | Upload, queue, inspect, and stream analysis status |
| /api/v1/models | Model inventory, compatibility, capabilities, provenance, and selection |
| /api/v1/reports | Analysis reports and downloads |
| /api/v1/datasets | Dataset inventory and validation workflows |
| /api/v1/security-intelligence | YARA, IOC extraction, MISP lookup, STIX, ATT&CK, CAPA and explanations |
| /api/v1/threat-intel | IOC pivoting and relationship graphs |
| /api/v1/cases | Investigation cases, notes, timelines, evidence and exports |
| /api/v1/watchlist and /api/v1/alerts | Watchlist and alert workflows |

When OpenAPI is enabled, the interactive API reference is available at /docs. See the authentication and deployment documentation before issuing API tokens or exposing an API endpoint.

## Architecture and technology

| Layer | Main technologies |
| --- | --- |
| Backend API | Python 3.11+, FastAPI, Uvicorn, Pydantic and Pydantic Settings |
| Analysis and parsing | Format-specific Python analyzers, LIEF, pefile, dnfile, Androguard and archive/document parsers |
| Machine learning | scikit-learn, XGBoost, LightGBM, SHAP and a schema-aware model registry |
| Security intelligence | YARA, STIX 2.1, optional PyMISP/MISP integration and ATT&CK mappings |
| Persistence | SQLAlchemy, SQLite by default, and Alembic migrations |
| Web console | React 19, TypeScript, Vite, Tailwind CSS and TanStack Query |
| Quality | pytest, pytest-cov, Ruff, Mypy, Vitest and Playwright tooling |

The application is designed to run as one service: FastAPI serves the API, the built React console, and the legacy dashboard routes. The default database is SQLite. Database schema changes are explicit operations rather than an automatic startup side effect.

## Security model and important boundaries

MalGuard has multiple application-level controls:

- Password-based accounts, signed server-side sessions, and bearer API tokens.
- Role checks and resource-scoped access controls for supported resources.
- CSRF protection for cookie-authenticated state changes.
- Explicit CORS origin allow-lists, rate limiting, and security headers including a nonce-based Content Security Policy.
- Bounded upload admission, generated storage names, archive inspection budgets, and supervised worker processes.
- Artifact hashes and model-sidecar validation for model integrity.

These controls reduce risk, but they do not turn the application into a complete malware sandbox.

**Important limitations:**

1. Uploaded files are processed by static analyzers and are not intentionally executed by the normal analysis pipeline. However, parsers still process attacker-controlled bytes.
2. The worker is a separate supervised process, but it runs under the service account and does not have a dedicated filesystem namespace, VM, or per-worker operating-system identity. Linux production workers additionally use kernel resource limits and a seccomp network-deny filter. Windows development does not provide equivalent seccomp or kernel memory limits.
3. New authenticated analyses are owner-scoped: the submitter's stable user ID is stored with the record, and another analyst cannot read that analysis or its report. Administrators retain an explicit cross-user access role. Legacy records without an owner ID remain readable by authenticated users for backward compatibility, so deployments that still contain those records are not a strict multi-tenant boundary for that legacy data.
4. Model coverage is narrower than static analyzer coverage. Unsupported or unvalidated file types and PE subtypes must remain inconclusive for ML rather than borrowing a prediction from another format.
5. The risk score is an evidence score, not a calibrated probability. It should support analyst triage, not replace independent verification or incident-response judgment.

For anything beyond local evaluation, use a dedicated isolated host or a stronger sandbox boundary and review [security limitations](docs/deployment/SECURITY_LIMITATIONS.md), [authentication](docs/security/AUTHENTICATION.md), [authorization](docs/security/AUTHORIZATION.md), and [execution isolation](docs/security/EXECUTION_ISOLATION.md).

## Getting started

### Option A — Docker Compose

Docker Compose is the recommended way to run the packaged service. It builds the application and its frontend, keeps persistent data in named volumes, and binds to loopback by default.

**PowerShell:**

~~~powershell
$env:MALGUARD_SECRET_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
docker compose up --build -d
docker compose --profile tools run --rm admin --username analyst --role admin
~~~

**Linux or macOS:**

~~~bash
export MALGUARD_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
docker compose up --build -d
docker compose --profile tools run --rm admin --username analyst --role admin
~~~

Open the console at http://127.0.0.1:8000. The default Compose binding is loopback-only; do not change it to a public interface without reviewing the deployment and security requirements.

The production secret must be at least 32 characters and must not be a known placeholder. Keep it outside source control.

### Option B — Local development

**Requirements:** Python 3.11 or later, Node.js 22, and npm.

~~~powershell
git clone https://github.com/ibr3himkhaled/MalGuard-AI.git
cd MalGuard-AI

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --require-virtualenv -r requirements-toolchain.txt
python -m pip install -r requirements.lock.txt
python -m pip install -e .

cd frontend
npm ci
npm run build
cd ..

python -m malguard.api.server_entry
~~~

For Linux or macOS, activate the virtual environment with:

~~~bash
source .venv/bin/activate
~~~

The React build is written to **frontend/dist**; FastAPI serves it when the build is present. To return to the legacy Jinja dashboard during development, set **MALGUARD_FRONTEND_LEGACY=1**.

For a local development secret, generate one with:

~~~bash
python -m malguard.security.generate_secret
~~~

Then place the generated value in your local environment configuration. For the recommended first administrator setup, use:

~~~bash
python -m malguard.security.create_admin
~~~

The command prompts for the password rather than accepting it as a command-line argument. See [authentication setup](docs/security/AUTHENTICATION.md).

## Database and configuration

All application settings use the **MALGUARD_** prefix. The most important settings are:

| Variable | Purpose |
| --- | --- |
| MALGUARD_SECRET_KEY | Required strong signing key in production |
| MALGUARD_DATABASE_URL | Explicit SQLAlchemy database URL; takes precedence over the data directory |
| MALGUARD_DATA_DIR | Directory for the default SQLite database and durable application stores |
| MALGUARD_UPLOAD_DIR | Staging directory for uploaded files |
| MALGUARD_MODEL_DIR | Production model directory |
| MALGUARD_EXPERIMENTAL_MODEL_DIR | Experimental model directory |
| MALGUARD_DATASET_DIR | Dataset root |
| MALGUARD_REPORT_DIR | Generated report directory |
| MALGUARD_MAX_UPLOAD_SIZE_MB | Maximum accepted upload size |
| MALGUARD_MAX_CONCURRENT_ANALYSES | Active worker count |
| MALGUARD_MAX_QUEUED_ANALYSES | Maximum queued analyses |
| MALGUARD_ANALYSIS_TIMEOUT_SECONDS | Per-analysis deadline |
| MALGUARD_MAX_WORKER_MEMORY_MB | Worker memory observation limit |

Defaults and the complete setting list are documented in [environment configuration](docs/deployment/ENVIRONMENT_CONFIGURATION.md).

**Migrations are deliberate operations.** The application entrypoint does not automatically upgrade a populated database. Inspect the resolved database target first, then follow the verified migration procedure:

~~~bash
python -m malguard.db.migrate_verified --show
python -m malguard.db.migrate_verified --upgrade --expect-path <exact-database-path>
~~~

Use the exact target printed by the **--show** command. Do not point migration commands at a production database unless you have followed the backup, verification, and explicit production-approval procedure in [database operations](docs/deployment/DATABASE_OPERATIONS.md).

## Development and verification

Install the development extras with **python -m pip install -e ".[dev]"** after installing the pinned requirements, then run the checks relevant to your change.

**Backend:**

~~~bash
python -m pytest
python -m ruff check .
python -m mypy .
~~~

**Frontend:**

~~~bash
cd frontend
npm ci
npm run typecheck
npm run lint
npm run test -- --run
npm run build
~~~

The GitHub Actions workflow runs Python lint/type checks, dependency auditing, frontend checks, migration verification, the container build, and the sharded core test suite. See [CI and testing](docs/quality/CI_AND_TESTING.md).

## Repository map

| Path | Responsibility |
| --- | --- |
| malguard/api/ | FastAPI application, routes, schemas and API presentation |
| malguard/analyzers/ | Static analyzers for supported file families |
| malguard/execution/ | Worker protocol, queue, process supervision and analysis lifecycle |
| malguard/ml/ | Feature contracts, inference, model routing, registry and explainability |
| malguard/risk/ | Static and model-signal risk scoring and explanations |
| malguard/security/ | Authentication, authorization, CSRF, headers, rate limits and upload controls |
| malguard/security_intelligence/ | YARA, IOC extraction, threat-intelligence and related scanning engines |
| malguard/forensics/ | Cases, IOC observations, attribution, watchlists and investigation data |
| malguard/db/ | SQLAlchemy models, sessions and Alembic migration history |
| malguard/dashboard/ | Legacy Jinja templates and static assets |
| frontend/ | React/TypeScript analyst console |
| desktop/ and packaging/ | Desktop and distribution tooling |
| config/ | Runtime settings and database resolution |
| scripts/ | Dataset, training, audit, evaluation and quality utilities |
| notebooks/ | Historical research and training notebooks |
| tests/ | Unit, integration, security and regression tests |
| docs/ | Architecture, ML, security, deployment, quality and project records |

Start with the [documentation index](docs/README.md) for the full guide to the architecture, operational runbooks, model lifecycle, evaluation methods, and security controls.

## Further reading

- [Detection pipeline](docs/architecture/DETECTION_PIPELINE_AUDIT.md)
- [Worker architecture](docs/architecture/WORKER_ARCHITECTURE.md)
- [ML capability and routing](docs/ml/ML_CAPABILITY_AND_ROUTING.md)
- [Feature coverage matrix](docs/ml/FEATURE_COVERAGE_MATRIX.md)
- [Model compatibility matrix](docs/ml/MODEL_COMPATIBILITY_MATRIX.md)
- [Training-entrypoint safety](docs/ml/TRAINING_ENTRYPOINT_SAFETY.md)
- [Execution isolation](docs/security/EXECUTION_ISOLATION.md)
- [Docker deployment](docs/deployment/DOCKER_DEPLOYMENT.md)
- [Environment configuration](docs/deployment/ENVIRONMENT_CONFIGURATION.md)
- [Database operations](docs/deployment/DATABASE_OPERATIONS.md)

---

MalGuard is intended to make static-analysis evidence easier to collect, explain, and investigate. Its strongest guarantee is not that every file receives a machine-learning verdict, but that unsupported, unmeasured, or unavailable capabilities are represented honestly instead of being turned into a misleading "benign" result.
