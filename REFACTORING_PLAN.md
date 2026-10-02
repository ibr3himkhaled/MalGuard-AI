# MalGuard v2.0 — Complete Refactoring Plan

## Architecture

```
malguard/
├── api/
│   ├── server.py              # FastAPI app + middleware
│   ├── deps.py                # Dependency injection (DB sessions, ML engine, etc.)
│   ├── schemas.py             # All Pydantic request/response models
│   └── routes/
│       ├── health.py          # GET /api/v1/health
│       ├── upload.py          # POST /api/v1/upload (upload only)
│       ├── analyze.py         # POST /api/v1/analyze (upload + analyze)
│       ├── analyses.py        # GET /api/v1/analyses (list), GET /api/v1/analyses/{id}
│       ├── models.py          # CRUD for ML models
│       ├── datasets.py        # Dataset management
│       └── reports.py         # PDF report generation
├── core/
│   ├── analyzer_router.py     # Routes file type → analyzer
│   ├── file_type_detector.py  # MIME + magic byte detection
│   ├── exceptions.py          # Custom exception hierarchy
│   └── events.py              # SSE event bus for real-time updates
├── analyzers/
│   ├── base.py                # Abstract BaseAnalyzer
│   ├── pe/                    # PE (EXE + DLL) analysis
│   ├── apk/                   # APK analysis
│   ├── pdf/                   # PDF analysis
│   ├── script/                # PS1/BAT/VBS/JS analysis
│   └── archive/               # ZIP/RAR/7z analysis
├── ml/
│   ├── engine.py              # MLEngine (predict, ensemble voting)
│   ├── ensemble.py            # EnsembleClassifier (RF + XGB + LGB weighted vote)
│   ├── explainability.py      # SHAP integration
│   ├── registry/
│   │   └── model_registry.py  # File-based model registry
│   └── training/
│       └── pipeline.py        # Training pipeline with metrics
├── risk/
│   ├── engine.py              # Multi-factor risk scoring
│   └── explainer.py           # Human-readable risk explanation
├── db/
│   ├── session.py             # Async SQLAlchemy session factory
│   ├── base.py                # DeclarativeBase + mixins
│   └── models/                # SQLAlchemy models
├── datasets/
│   ├── base.py                # Abstract BaseDatasetAdapter
│   ├── adapters/              # EMBER, BODMAS, etc.
│   └── pipeline/              # Validator, Preprocessor, Balancer
├── security/
│   ├── upload_sanitizer.py    # File validation
│   ├── quarantine.py          # Quarantine management
│   └── limits.py              # Size/depth limits
├── dashboard/
│   ├── routes.py              # Dashboard HTML routes
│   ├── templates/             # Jinja2 + HTMX templates
│   └── static/                # CSS, JS, images
├── common/
│   ├── types.py               # Shared dataclasses
│   ├── constants.py           # Enums and constants
│   └── utils/                 # Logger, hash, file utils
└── report/
    └── generator.py           # PDF report generation
```

## Phase 1: Backend Foundation

### 1.1 Fix DB Integration
- Wire `analysis_store.py` → SQLAlchemy (persist analyses)
- Run Alembic migrations
- Use async sessions properly

### 1.2 Implement Background Analysis
- Replace sync analysis with `BackgroundTasks`
- Add analysis status tracking (queued → processing → completed/failed)
- Add SSE endpoint for real-time progress

### 1.3 Fix Critical Bugs
- Risk engine key mismatches (`network_indicators` → `num_network_indicators`)
- Add `imblearn` to deps or remove balancer
- Remove hardcoded paths
- Wire quarantine into analyze flow
- Wire SHAP explainability into analyze flow

### 1.4 Clean Architecture
- Single `schemas.py` for all Pydantic models
- Proper dependency injection via `deps.py`
- Remove dead code (train_full_apk.py, _debug_labels.py)

## Phase 2: ML System

### 2.1 Ensemble Model
- `EnsembleClassifier`: RF + XGBoost + LightGBM with weighted voting
- Configurable weights per model
- Soft voting (average predict_proba)

### 2.2 SHAP Explainability
- TreeExplainer for tree-based models
- Global feature importance + per-sample explanation
- Cache explanations for repeated analyses

### 2.3 Training Pipeline
- Train on EMBER2024 PE (full dataset via Colab)
- Hyperparameter tuning with Optuna
- Cross-validation with time-based splits
- Auto-register best model to registry

### 2.4 Model Versioning
- Version models (v1.0, v2.0, ...)
- A/B testing support (shadow mode)
- Model performance monitoring

## Phase 3: Frontend (HTMX + Tailwind)

### 3.1 Dashboard
- Overview stats (total analyses, malware rate, avg risk)
- Recent analyses list with status badges
- Risk distribution chart (Chart.js)
- File type distribution chart

### 3.2 Upload & Analyze
- Drag-and-drop file upload
- Real-time analysis progress (HTMX SSE polling)
- Animated progress indicators
- Result cards with risk score, ML verdict, SHAP breakdown

### 3.3 Analysis Detail
- Full risk breakdown with colored severity bars
- SHAP waterfall chart (feature contributions)
- ML model info (which model, confidence, threshold)
- One-click PDF report download

### 3.4 History
- Searchable/filterable analysis history table
- Pagination
- Export to CSV

### 3.5 Model Management
- List registered models with performance metrics
- Activate/deactivate models
- Compare model performance side-by-side

### 3.6 Design System
- Dark mode (default) + light mode toggle
- Gradient accents (blue → purple)
- Smooth HTMX transitions
- Mobile responsive
- Loading skeletons
- Toast notifications
