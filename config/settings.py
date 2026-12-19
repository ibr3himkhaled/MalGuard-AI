from __future__ import annotations

import ipaddress
import os
import secrets
from pathlib import Path
from typing import Literal

from pydantic import Field, PrivateAttr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

#: The repository root. ``.env`` is loaded from here regardless of the process
#: working directory, matching how ``alembic_ini_path`` and the database
#: resolver already treat relative paths.
REPO_ROOT = Path(__file__).resolve().parent.parent

#: Values that are shipped anywhere in the tree and are therefore public
#: knowledge. Treat them exactly like a missing secret.
PLACEHOLDER_SECRETS = frozenset(
    {
        "",
        "change-this-in-production",
        "changeme",
        "change_me",
        "change-me",
        "secret",
        "insecure-default",
        "malguard",
    }
)

MIN_SECRET_LENGTH = 32


class Settings(BaseSettings):
    _secret_key_ephemeral: bool = PrivateAttr(default=False)

    model_config = SettingsConfigDict(
        # Absolute: a stray .env in the launch directory must not redirect the
        # database, and the repo's .env must be found from any working
        # directory. A relative env_file was resolved against the CWD.
        # Analysis workers are a separate trust boundary. Their parent passes
        # an explicit, non-secret environment and effective worker settings;
        # loading the repository .env would silently re-import API credentials.
        env_file=(
            None
            if os.environ.get("MALGUARD_WORKER_PROCESS") == "1"
            else str(REPO_ROOT / ".env")
        ),
        env_prefix="MALGUARD_",
        case_sensitive=False,
    )

    env: Literal["development", "staging", "production"] = "development"
    debug: bool = True
    host: str = "0.0.0.0"
    port: int = 8000

    #: Signing key for session cookies and CSRF binding. No default on purpose:
    #: an unset key is rejected outright in production and replaced by a
    #: random per-process key in development (see ``_resolve_secret_key``).
    secret_key: str = ""

    #: M7 persistence. The default and verified deployment path is a local
    #: SQLite file, so a fresh checkout runs with no external service. The
    #: SQLAlchemy schema/query layer is intended to accept a PostgreSQL DSN via
    #: ``MALGUARD_DATABASE_URL``, but production migrations and backup/restore
    #: have not been certified against PostgreSQL. See DATABASE_OPERATIONS.md.
    #: The DSN itself is never logged or returned by the API.
    database_url: str = ""
    #: Seconds SQLite waits for a write lock before giving up. The M4 worker
    #: pool keeps DB access in the API process, so contention is short, but a
    #: busy timeout turns a transient collision into a short wait instead of an
    #: "database is locked" error.
    database_busy_timeout_ms: int = 5_000
    #: WAL lets readers proceed during a write. Only meaningful for SQLite.
    database_sqlite_wal: bool = True
    #: Alembic configuration used by startup migration, the ``migrate_legacy``
    #: command and the recovery tooling. Relative paths resolve against the
    #: project root so a deployment can move the repository without editing code.
    alembic_config_path: str = "alembic.ini"

    #: M7 feature-vector storage. Off by default: a feature vector is a large,
    #: derived artefact whose only consumer would be a future, *validated* SHAP
    #: background distribution. Turning it on stores vectors; see
    #: ``docs/ml/FEATURE_STORAGE.md`` before enabling it in production.
    feature_storage_enabled: bool = False
    #: Hard cap on stored vectors, enforced oldest-first. ``0`` means the cap is
    #: disabled and retention is governed only by ``feature_retention_days``.
    feature_storage_max_vectors: int = 10_000
    #: Vectors older than this are pruned opportunistically. ``0`` disables
    #: age-based pruning.
    feature_retention_days: int = 90
    #: Refuse a vector whose length disagrees with the feature schema instead of
    #: storing a misaligned vector. Turning this off would let a schema-drifted
    #: vector masquerade as comparable, so it is not a supported setting.
    feature_storage_require_schema_match: bool = True

    upload_dir: str = "./uploads"
    quarantine_dir: str = "./quarantine"
    #: Keep a copy of an upload whose verdict is ``malicious`` (SEC-20).
    #: Off by default: retaining malware is a storage and retention decision
    #: (disk sizing, access control, backup exclusion, expiry), not a detection
    #: behaviour. The upload itself is deleted after analysis either way.
    quarantine_malicious: bool = False

    # --- Phase 12: managed retention / retro-hunt / rescan --------------
    #: Default-off managed retention. When disabled, samples follow the existing
    #: delete-after-analysis policy and previously deleted samples cannot be rescanned.
    retention_enabled: bool = False
    retention_dir: str = "./data/retention"
    retention_days: int = 30
    retention_max_total_mb: int = 2048
    retention_max_sample_mb: int = 100
    rescan_max_concurrent_jobs: int = 1
    rescan_max_samples_per_job: int = 100
    rescan_timeout_seconds: int = 300
    scheduler_enabled: bool = False
    scheduler_poll_seconds: int = 60
    model_dir: str = "./models"
    #: Optional external SHA-256 pin for model-manifest.json. Store this value
    #: in deployment configuration outside the model directory.
    model_manifest_sha256: str = ""
    #: Explicit root for experimental candidates. Empty means the historical
    #: ``<model_dir>/../experiments``. In a container this is mounted read-only;
    #: it is an operator setting, never a request parameter. See
    #: ``resolve_experimental_root`` -- candidates are discovered there, never
    #: copied into the production directory by discovery.
    experimental_model_dir: str = ""
    #: Cross-process model refresh generation counter file. Empty means
    #: ``<model_dir>/model_refresh.gen``. Used for multi-process refresh
    #: coordination without external brokers.
    refresh_generation_file: str = ""
    #: Minimum seconds between generation counter file checks.
    #: Prevents excessive I/O when polling for cross-process refresh.
    refresh_poll_interval_seconds: float = 5.0
    dataset_dir: str = "./datasets"
    #: Pinned MITRE ATT&CK Enterprise STIX 2.1 bundle. Empty means the
    #: repository's verification copy is used when present; otherwise ATT&CK
    #: mapping reports external_service_unavailable rather than guessing.
    attack_dataset_path: str = ""
    report_dir: str = "./reports"
    #: Empty means the platform default: %LOCALAPPDATA%\MalGuard\database on
    #: Windows, <repo>/data elsewhere. A configured value still wins.
    data_dir: str = ""

    max_upload_size_mb: int = 200
    #: Concurrent multipart uploads admitted before the framework parses the
    #: body. Separate from analysis capacity: a slow upload must not hold a
    #: worker slot, and a queued analysis must not hold an upload slot.
    max_concurrent_uploads: int = 4
    max_archive_depth: int = 5
    max_decompression_ratio: int = 20
    #: Upper bound on the ZIP central directory a parser may materialise.
    #: Checked from the EOCD/ZIP64 records before ``zipfile.ZipFile`` is built.
    max_zip_central_directory_bytes: int = 16 * 1024 * 1024
    analysis_timeout_seconds: int = 300

    # --- Optional threat engines ---------------------------------------
    #: YARA signature scanning. Enabled by default when yara-python is
    #: installed; disabling it only skips an optional evidence source.
    yara_enabled: bool = True
    yara_timeout_seconds: float = 30.0
    #: Optional server-controlled YARA trust registry. Empty means the
    #: repository ``config/yara_trusted_rules.json`` when present, otherwise an
    #: empty (fail-closed) registry.
    yara_trusted_rules_path: str = ""
    #: Root containing inert YARA fixture directories, each named by fixture_id.
    #: Empty disables the rule-test endpoint until an operator configures data.
    yara_fixture_dir: str = ""

    #: Optional Mandiant capa integration. Only PE/ELF inputs are applicable.
    #: An empty path falls back to bundled/PATH discovery.
    capa_enabled: bool = True
    capa_path: str = ""
    capa_rules_dir: str = ""
    capa_timeout_seconds: float = 60.0

    #: Optional read-only MISP threat-intelligence enrichment. Disabled unless
    #: explicitly enabled with a URL and API key.
    misp_enabled: bool = False
    misp_url: str = ""
    misp_api_key: str = Field(default="", repr=False)
    misp_verify_tls: bool = True
    misp_timeout: int = 10

    # --- M4: bounded execution (see docs/security/EXECUTION_ISOLATION.md) ---
    # Worker processes running untrusted parsers. Sized for a 16 GB dev box:
    # 2 x 2048 MB soft cap leaves >11 GB for the API process and the OS.
    max_concurrent_analyses: int = 2
    # Jobs allowed to wait for a free worker. Anything beyond is rejected with
    # 429 instead of being buffered without limit.
    max_queued_analyses: int = 8
    # Soft per-worker RSS ceiling polled by the supervisor (psutil).
    max_worker_memory_mb: int = 2048
    #: Require Linux Landlock filesystem confinement for analysis workers.
    #: Production Compose enables this and fails closed if the kernel lacks it.
    require_worker_landlock: bool = False
    #: Require the Linux worker seccomp network-deny filter. Enabled by production Compose.
    require_worker_seccomp: bool = False
    # How long a worker may stay idle before the supervisor reclaims it.
    worker_idle_timeout_seconds: int = 300

    # --- M4: archive inspection budgets (truncating, never unbounded) ---
    max_archive_entries: int = 1_000
    #: Bounded member inspection (archives). The listing walk stays as it is;
    #: these cap the extra work of reading member heads, so an archive analysis
    #: cannot be turned into a full extraction by an upload.
    max_archive_members_inspected: int = 50
    max_archive_member_head_bytes: int = 65_536
    max_archive_inspection_bytes: int = 4 * 1024 * 1024
    max_archive_inspection_seconds: float = 2.0
    max_archive_member_declared_bytes: int = 32 * 1024 * 1024
    #: Fixed shape for the member-findings list: a 50-member archive cannot
    #: grow the record beyond this many entries.
    max_archive_member_findings: int = 20
    #: An APK is a ZIP container but not a generic archive: a real package
    #: carries thousands of resource entries. The generic 1,000-entry budget
    #: would misclassify a normal APK as an unreadable archive, so the APK
    #: path gets its own budget instead of weakening the archive bound.
    max_apk_archive_entries: int = 5_000
    max_total_extracted_mb: int = 512
    archive_time_budget_seconds: float = 15.0

    # --- M5: sessions, cookies and CSRF -------------------------------
    #: Idle lifetime of a browser session before it must authenticate again.
    session_ttl_seconds: int = 43_200  # 12 h
    #: Hard ceiling on a session regardless of activity (also the cookie age).
    session_absolute_ttl_seconds: int = 604_800  # 7 d
    session_cookie_name: str = "malguard_session"
    csrf_cookie_name: str = "malguard_csrf"
    cookie_same_site: Literal["lax", "strict", "none"] = "lax"
    #: Must be true for any HTTPS deployment. Default True for security; set
    #: False only for local HTTP development.
    cookie_secure: bool = True

    # --- M5: CORS ------------------------------------------------------
    #: Explicit allow-list, comma separated. "*" with credentials is refused.
    cors_allowed_origins: str = "http://127.0.0.1:8000,http://localhost:8000"
    cors_allow_credentials: bool = True

    # --- M5: client identification ------------------------------------
    #: Comma separated numeric proxy IP addresses or CIDR networks trusted
    #: to set ``X-Forwarded-For``. Hostnames and wildcards are rejected.
    trusted_proxies: str = ""

    # --- M5: rate limits (requests per window, all enforced in memory) -
    rate_limit_window_seconds: int = 60
    #: Generic authenticated API reads. Sized for the dashboard's 300 ms poll.
    rate_limit_per_minute: int = 600
    login_rate_limit_per_minute: int = 5
    #: Additional distributed-guessing resistance keyed by a username digest.
    #: This in-memory budget is independent of the source-IP login bucket.
    login_account_rate_limit_per_15_minutes: int = 20
    upload_rate_limit_per_minute: int = 10
    analysis_rate_limit_per_minute: int = 10
    report_rate_limit_per_minute: int = 30
    admin_rate_limit_per_minute: int = 10

    # --- M5: first-run and API surface --------------------------------
    #: Only ever honoured while the user store is empty. Creating the first
    #: admin over HTTP otherwise is refused with 409.
    enable_first_run_setup: bool = False
    #: OpenAPI /docs /redoc expose the API surface; disable in production.
    enable_openapi: bool = True

    #: Run pending Alembic migrations when the application starts.
    #:
    #: Normally true, and the single path by which a schema change reaches a
    #: database. Set false to start against a database that is deliberately
    #: behind head without migrating it -- for example a production database
    #: restored to a known-good older revision, where upgrading it is a separate
    #: reviewed decision. The health endpoint reports the schema as not current,
    #: so a process running against a stale schema is visible rather than
    #: silently serving incompatible rows.
    migrate_on_startup: bool = True

    default_model_version: str = "latest"
    ml_confidence_threshold: float = 0.5

    log_level: str = "INFO"
    log_file: str = "./logs/malguard.log"

    # ------------------------------------------------------------- derived

    @property
    def upload_path(self) -> Path:
        return Path(self.upload_dir)

    @property
    def quarantine_path(self) -> Path:
        return Path(self.quarantine_dir)

    @property
    def retention_path(self) -> Path:
        return Path(self.retention_dir)

    @property
    def retention_max_total_bytes(self) -> int:
        return self.retention_max_total_mb * 1024 * 1024

    @property
    def retention_max_sample_bytes(self) -> int:
        return self.retention_max_sample_mb * 1024 * 1024

    @property
    def model_path(self) -> Path:
        return Path(self.model_dir)

    @property
    def experimental_model_path(self) -> Path:
        """Configured experimental root, or the ``experiments`` sibling.

        Kept as a property rather than baked into a constant so a deployment can
        point a read-only mount at the candidates without moving files into the
        directory the inference service reads.
        """
        raw = self.experimental_model_dir.strip()
        if raw:
            return Path(raw).expanduser()
        return self.model_path.parent / "experiments"

    @property
    def dataset_path(self) -> Path:
        return Path(self.dataset_dir)

    @property
    def report_path(self) -> Path:
        return Path(self.report_dir)

    @property
    def data_path(self) -> Path:
        """Absolute data directory; empty means the platform default.

        A relative setting resolves against the repo, and the Windows default is
        ``%LOCALAPPDATA%\\MalGuard\\database`` -- the same choice
        :func:`config.database.resolve_database` makes. The credential stores
        follow this property, so they stay next to the database regardless of
        the launch method or working directory.
        """
        raw = (self.data_dir or "").strip()
        if not raw:
            from config.database import default_data_dir

            return default_data_dir()
        path = Path(raw).expanduser()
        if not path.is_absolute():
            path = REPO_ROOT / path
        return path.resolve()

    @property
    def database_path(self) -> Path:
        """Filesystem location of the SQLite database.

        Derived from ``data_dir``, so ``MALGUARD_DATA_DIR`` redirects it.

        **This is only the SQLite fallback.** If :attr:`database_url` is set --
        and ``.env`` used to set it to ``sqlite:///./data/malguard.db`` by
        default -- then :attr:`sqlalchemy_url` returns that instead and every
        component that actually connects (Alembic, FastAPI, the CLI, workers)
        ignores this path entirely.

        That silent override caused the 2026-09-29 production-database
        incident: ``MALGUARD_DATA_DIR`` was set, ``database_path`` visibly moved
        to a temp directory, and the migration still hit production. ``.env`` now
        ships ``MALGUARD_DATABASE_URL`` **empty** so this path is live by
        default, and :func:`config.database.resolve_database` is the single
        place the precedence is decided and reported.

        Do not reason about the target from this property. Call
        :func:`config.database.resolve_database` and read ``.path``.
        """
        return self.data_path / "malguard.db"

    @property
    def alembic_ini_path(self) -> Path:
        """Absolute path to the Alembic configuration.

        Relative values resolve against the project root, which is the parent of
        ``config/``. Resolving this way keeps the setting independent of the
        process working directory, so ``pytest`` from a subdirectory and a
        service started from ``/`` both find the same file.
        """
        candidate = Path(self.alembic_config_path)
        if candidate.is_absolute():
            return candidate
        return Path(__file__).resolve().parent.parent / candidate

    @property
    def sqlalchemy_url(self) -> str:
        """The URL actually handed to SQLAlchemy.

        Kept for compatibility, but **prefer**
        :func:`config.database.resolve_database`. This property cannot explain
        *why* a target was chosen, and that is the information needed when a run
        goes to the wrong database.

        An explicit ``database_url`` wins, which is how a deployment points at
        PostgreSQL. Note that "explicit" means set *anywhere*, including
        ``.env`` -- which is exactly what made ``MALGUARD_DATA_DIR`` look
        effective while being ignored. ``.env`` now ships this empty.
        """
        from config.database import resolve_database

        return resolve_database(settings=self).url

    @property
    def users_path(self) -> Path:
        return self.data_path / "users.json"

    @property
    def sessions_path(self) -> Path:
        return self.data_path / "sessions.json"

    @property
    def api_tokens_path(self) -> Path:
        return self.data_path / "api_tokens.json"

    @property
    def secret_key_is_ephemeral(self) -> bool:
        """Whether the session key was generated for this process only."""
        return self._secret_key_ephemeral

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def max_total_extracted_bytes(self) -> int:
        return self.max_total_extracted_mb * 1024 * 1024

    @property
    def max_worker_memory_bytes(self) -> int:
        return self.max_worker_memory_mb * 1024 * 1024

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]

    @property
    def trusted_proxy_set(self) -> set[str]:
        return {p.strip().lower() for p in self.trusted_proxies.split(",") if p.strip()}

    # ------------------------------------------------------------ validation

    @field_validator(
        "yara_enabled",
        "capa_enabled",
        "misp_enabled",
        "misp_verify_tls",
        mode="before",
    )
    @classmethod
    def _safe_optional_engine_bool(cls, value, info):
        """Malformed optional-integration flags must not block startup."""
        defaults = {
            "yara_enabled": True,
            "capa_enabled": True,
            "misp_enabled": False,
            "misp_verify_tls": True,
        }
        if isinstance(value, bool):
            return value
        text = str(value).strip().lower() if value is not None else ""
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off"}:
            return False
        return defaults[info.field_name]

    @field_validator("yara_timeout_seconds", "capa_timeout_seconds", mode="before")
    @classmethod
    def _safe_optional_engine_timeout(cls, value, info):
        default = 30.0 if info.field_name == "yara_timeout_seconds" else 60.0
        try:
            parsed = float(value)
        except (TypeError, ValueError):
            return default
        return parsed if parsed > 0 else default

    @field_validator("misp_timeout", mode="before")
    @classmethod
    def _safe_misp_timeout(cls, value):
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return 10
        return parsed if parsed > 0 else 10

    @model_validator(mode="after")
    def _resolve_secret_key(self) -> "Settings":
        """Never ship a usable default secret.

        Production fails closed with an actionable message that names the
        variable but never echoes a value. Development falls back to a random
        per-process key so sessions are still signed with 256 bits of entropy;
        the trade-off (sessions die on restart) is logged, not silently taken.
        """
        key = (self.secret_key or "").strip()
        weak = key.lower() in PLACEHOLDER_SECRETS or len(key) < MIN_SECRET_LENGTH
        if weak:
            if self.env == "production":
                raise ValueError(
                    "MALGUARD_SECRET_KEY is missing or is a known placeholder. "
                    f"Set it to at least {MIN_SECRET_LENGTH} random characters "
                    "(for example: python -m malguard.security.generate_secret). "
                    "Refusing to start with an unsigned session secret."
                )
            self.secret_key = secrets.token_urlsafe(48)
            self._secret_key_ephemeral = True
        else:
            self.secret_key = key
            self._secret_key_ephemeral = False
        return self

    @model_validator(mode="after")
    def _validate_cookie_and_cors(self) -> "Settings":
        # Uvicorn trusts forwarded headers before application middleware runs.
        # Accept numeric IPs/CIDRs only and reject broad /0 networks.
        for proxy in self.trusted_proxy_set:
            if proxy == "*":
                raise ValueError(
                    "MALGUARD_TRUSTED_PROXIES must not contain '*'; it must "
                    "contain only IP addresses or CIDR networks."
                )
            try:
                network = ipaddress.ip_network(proxy, strict=False)
            except ValueError as exc:
                raise ValueError(
                    "MALGUARD_TRUSTED_PROXIES must contain only IP addresses "
                    "or CIDR networks; hostnames and wildcards are not accepted."
                ) from exc
            if network.prefixlen == 0:
                raise ValueError(
                    "MALGUARD_TRUSTED_PROXIES must contain only IP addresses "
                    "or CIDR networks narrower than /0; trust must be limited "
                    "to known reverse-proxy addresses."
                )

        # HTTP bootstrap is an operator convenience for local development only.
        if self.env == "production":
            self.enable_first_run_setup = False
            self.require_worker_seccomp = True
        if self.env == "production" and not self.cookie_secure:
            raise ValueError(
                "MALGUARD_COOKIE_SECURE=false is refused in production: session "
                "cookies would travel over cleartext. Terminate TLS in front of "
                "the application and leave cookie_secure enabled."
            )
        if self.cookie_same_site == "none" and not self.cookie_secure:
            raise ValueError(
                "MALGUARD_COOKIE_SAME_SITE=none requires MALGUARD_COOKIE_SECURE=true; "
                "browsers reject SameSite=None cookies that are not Secure."
            )
        origins = self.cors_origins
        if "*" in origins and self.cors_allow_credentials:
            raise ValueError(
                "MALGUARD_CORS_ALLOWED_ORIGINS must not contain '*' while "
                "MALGUARD_CORS_ALLOW_CREDENTIALS is true: browsers refuse the "
                "combination and it would defeat credentialed-request checks."
            )
        return self


settings = Settings()
