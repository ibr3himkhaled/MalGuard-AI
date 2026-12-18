"""Mandiant capa integration for MalGuard Security Intelligence Layer.

capa identifies capabilities present in supported executable files. It is an
independent analysis engine — not a replacement for the existing PE, ELF, or
.NET analyzers.

Supported formats (static analysis only): PE, ELF.
Unsupported formats: PDF, DOCX, XLSX, MSI, ZIP, RAR, 7Z, TAR, GZIP, scripts.
No arbitrary format conversion or extraction is performed to make capa
process a file.

Execution is isolated: explicit executable path, argument arrays (no shell=
True), restricted working directory, timeout, output-size limits.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, BinaryIO

import psutil

from malguard.common.redaction import redact_host_paths

_MAX_DIAGNOSTIC_TEXT = 2000


def _bounded_diagnostic(value: str | None) -> str:
    """One sanitized, bounded diagnostic excerpt (never a full host path)."""
    if not value:
        return ""
    return redact_host_paths(str(value))[:_MAX_DIAGNOSTIC_TEXT]


class CapaStatus(str, Enum):
    """capa execution status."""

    COMPLETED_WITH_FINDINGS = "completed_with_findings"
    COMPLETED_NO_FINDINGS = "completed_no_findings"
    UNSUPPORTED_INPUT = "unsupported_input"
    DISABLED = "disabled"
    NOT_CONFIGURED = "not_configured"
    TIMEOUT = "timeout"
    ERROR = "error"
    EXTERNAL_SERVICE_UNAVAILABLE = "external_service_unavailable"


@dataclass
class CapaMatch:
    """One capa capability match."""

    rule_name: str
    namespace: str | None = None
    capability_description: str | None = None
    mbc_references: list[str] = field(default_factory=list)
    attck_references: list[str] = field(default_factory=list)
    scope: str | None = None  # e.g., "function", "file", "basic block"
    match_details: dict[str, Any] = field(default_factory=dict)
    file_offset: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_name": self.rule_name,
            "namespace": self.namespace,
            "capability_description": self.capability_description,
            "mbc_references": self.mbc_references,
            "attck_references": self.attck_references,
            "scope": self.scope,
            "match_details": self.match_details,
            "file_offset": self.file_offset,
        }


@dataclass
class CapaResult:
    """Result of running capa on one file."""

    status: CapaStatus = CapaStatus.DISABLED
    file_path: str | None = None
    file_format: str | None = None
    file_sha256: str | None = None
    capa_version: str | None = None
    ruleset_version: str | None = None
    matches: list[CapaMatch] = field(default_factory=list)
    error: str | None = None
    runtime_ms: float | None = None
    limitations: list[str] = field(default_factory=list)
    #: Sanitized execution facts (exit code, bounded stderr/stdout excerpts,
    #: invocation, installed version) kept beside the stable ``error`` string.
    diagnostics: dict[str, Any] = field(default_factory=dict)

    @property
    def has_matches(self) -> bool:
        return len(self.matches) > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "file_path": (
                Path(self.file_path.replace("\\", "/")).name
                if self.file_path
                else None
            ),
            "file_format": self.file_format,
            "file_sha256": self.file_sha256,
            "capa_version": self.capa_version,
            "ruleset_version": self.ruleset_version,
            "matches": [m.to_dict() for m in self.matches],
            "error": self.error,
            "runtime_ms": self.runtime_ms,
            "limitations": self.limitations,
            "has_matches": self.has_matches,
            "diagnostics": self.diagnostics,
        }

    def to_evidence(self, collector, analysis_id: str, file_sha256: str):
        """Convert capa results to :class:`Evidence` objects."""
        evidence = []
        for match in self.matches:
            evidence.append(
                collector.capa_finding(
                    engine="capa",
                    component="capa_runner",
                    finding_type="capa_capability",
                    description=match.capability_description or f"capa rule {match.rule_name} matched",
                    severity="informational",
                    matched_rule=match.rule_name,
                    matched_rule_version=None,
                    confidence=None,
                    source_reference=match.namespace,
                    attck_technique_id=match.attck_references[0] if match.attck_references else None,
                    limitations=[
                        "capa capability indicates software behavior, which may be legitimate",
                        "static analysis only; execution not observed",
                    ],
                    tags=["capa"] + match.mbc_references,
                    raw_evidence_reference=f"{match.namespace}:{match.rule_name}" if match.namespace else match.rule_name,
                )
            )
        return evidence


class CapaRunner:
    """Runs capa in isolated mode on supported executable formats.

    Only PE and ELF files are supported. Other formats return
    ``unsupported_input`` without attempting execution.
    """

    SUPPORTED_FORMATS = frozenset({"pe", "elf"})

    #: Discovered capa binary and rules directory (set at import time).
    CAPA_BINARY: str | None = None
    CAPA_RULES_DIR: str | None = None
    #: Process-level cache keyed by (root, file metadata signature).
    _RULESET_FINGERPRINT_CACHE: dict[object, str] = {}

    @classmethod
    def _discover_capa(cls) -> tuple[str | None, str | None]:
        """Locate the capa binary and rules directory.

        Prefers the MalGuard-bundled capa v10.0.0 (downloaded from
        https://github.com/mandiant/capa/releases/tag/v10.0.0) with its
        accompanying capa-rules checkout, then falls back to a PATH lookup.
        Paths are resolved relative to the repository root so the checkout is
        portable across machines.
        """
        import shutil
        from pathlib import Path

        if getattr(sys, "frozen", False):
            repo_root = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
            # Short root-level paths keep the generated NSIS source path under
            # the Windows 260-character limit.
            bundled_binary = repo_root / "capa" / "capa.exe"
            bundled_rules = repo_root / "capa-rules"
        else:
            repo_root = Path(__file__).resolve().parents[3]
            verification_dir = (
                repo_root
                / "experiments"
                / "security_intelligence"
                / "operational_verification"
            )
            bundled_binary = verification_dir / "capa-v10.0.0" / "capa.exe"
            bundled_rules = (
                verification_dir / "capa-rules-master" / "capa-rules-master"
            )
        if bundled_binary.is_file() and bundled_rules.is_dir():
            return str(bundled_binary), str(bundled_rules)

        binary = shutil.which("capa")
        if binary:
            return binary, None

        candidates = [
            "/usr/local/bin/capa",
            "/usr/bin/capa",
            "C:\\Program Files\\capa\\capa.exe",
            "C:\\capa\\capa.exe",
        ]
        for c in candidates:
            if os.path.isfile(c):
                return c, None
        return None, None

    @staticmethod
    def _configured_setting(name: str, default):
        env_names = {
            "capa_enabled": "MALGUARD_CAPA_ENABLED",
            "capa_path": "MALGUARD_CAPA_PATH",
            "capa_rules_dir": "MALGUARD_CAPA_RULES_DIR",
            "capa_timeout_seconds": "MALGUARD_CAPA_TIMEOUT_SECONDS",
        }
        env_name = env_names.get(name)
        if env_name and env_name in os.environ:
            raw = os.environ.get(env_name, "")
            if name == "capa_enabled":
                text = raw.strip().lower()
                if text in {"1", "true", "yes", "on"}:
                    return True
                if text in {"0", "false", "no", "off"}:
                    return False
                return default
            if name == "capa_timeout_seconds":
                try:
                    parsed = float(raw)
                except (TypeError, ValueError):
                    return default
                return parsed if parsed > 0 else default
            return raw.strip()
        try:
            from config.settings import settings

            return getattr(settings, name, default)
        except Exception:  # pragma: no cover - optional settings boundary
            return default

    def __init__(
        self,
        capa_binary: str | None = None,
        rules_dir: str | None = None,
        timeout_seconds: float | None = None,
        max_output_bytes: int = 10 * 1024 * 1024,
        work_dir: str | None = None,
        enabled: bool | None = None,
    ) -> None:
        detected_binary, detected_rules = self._discover_capa()
        configured_binary = str(
            self._configured_setting("capa_path", "") or ""
        ).strip()
        configured_rules = str(
            self._configured_setting("capa_rules_dir", "") or ""
        ).strip()
        self.capa_binary = capa_binary or configured_binary or detected_binary
        self.rules_dir = rules_dir or configured_rules or detected_rules
        if timeout_seconds is None:
            try:
                timeout_seconds = float(
                    self._configured_setting("capa_timeout_seconds", 60.0)
                )
            except (TypeError, ValueError):
                timeout_seconds = 60.0
            if timeout_seconds <= 0:
                timeout_seconds = 60.0
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.work_dir = work_dir or tempfile.gettempdir()
        if enabled is None:
            enabled = bool(self._configured_setting("capa_enabled", True))
        self.enabled = bool(enabled)
        self._availability_signature: tuple[str, int, int] | None = None
        self._availability_checked = False
        self._availability_available = False

    @staticmethod
    def _restricted_environment() -> dict[str, str]:
        """Environment shared by the version probe and the actual CAPA process."""
        return {
            key: os.environ[key]
            for key in (
                "PATH",
                "SYSTEMROOT",
                "SYSTEMDRIVE",
                "WINDIR",
                "TEMP",
                "TMP",
                "HOME",
                "USERPROFILE",
                "USERNAME",
                "LOCALAPPDATA",
                "PROGRAMDATA",
            )
            if key in os.environ
        }

    def is_available(self) -> bool:
        """Confirm CAPA can start and answer a bounded version probe.

        File existence alone is not an availability check. The probe receives
        no sample path, discards output, uses a restricted environment and is
        terminated with its process tree if it exceeds the short time budget.
        """
        if not self.capa_binary:
            return False
        try:
            binary_path = Path(self.capa_binary).expanduser().resolve(strict=True)
            binary_stat = binary_path.stat()
        except (OSError, RuntimeError):
            return False
        if not binary_path.is_file():
            return False
        if os.name != "nt" and not os.access(binary_path, os.X_OK):
            return False

        signature = (
            str(binary_path),
            int(binary_stat.st_mtime_ns),
            int(binary_stat.st_size),
        )
        if self._availability_checked and self._availability_signature == signature:
            return self._availability_available

        self._availability_signature = signature
        self._availability_checked = True
        self._availability_available = False
        proc = None
        try:
            proc = subprocess.Popen(
                [str(binary_path), "--version"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=self.work_dir,
                env=self._restricted_environment(),
            )
            self._availability_available = proc.wait(timeout=3.0) == 0
        except subprocess.TimeoutExpired:
            if proc is not None:
                self._kill_process_tree(proc)
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
        except (OSError, subprocess.SubprocessError):
            self._availability_available = False
        return self._availability_available

    def is_rules_ready(self) -> bool:
        """Whether configured rules exist; unset rules defer to capa defaults."""
        if not self.rules_dir:
            return True
        root = Path(self.rules_dir)
        if not root.is_dir():
            return False
        return any(
            path.is_file()
            for path in root.rglob("*")
            if path.suffix.lower() in {".yml", ".yaml"}
        )

    def is_format_supported(self, file_format: str) -> bool:
        """Whether capa supports this file format."""
        return file_format.lower() in self.SUPPORTED_FORMATS

    def _ruleset_fingerprint(self) -> str | None:
        """Stable SHA-256 over the rule files actually loaded by capa.

        capa's JSON does not report a ruleset version, so the fingerprint is
        computed from the rule tree itself. The cache is per directory and
        invalidated by file metadata changes, never shared across distinct
        rule trees.
        """
        if not self.rules_dir or not os.path.isdir(self.rules_dir):
            return None
        root = Path(self.rules_dir).resolve()
        paths = sorted(
            path
            for path in root.rglob("*")
            if path.is_file() and path.suffix.lower() in {".yml", ".yaml"}
        )
        cache_key = (
            str(root),
            tuple(
                (
                    str(path.relative_to(root)),
                    path.stat().st_mtime_ns,
                    path.stat().st_size,
                )
                for path in paths
            ),
        )
        import hashlib

        # Always hash the loaded rule bytes. Reusing a metadata-keyed digest
        # returned a stale fingerprint after a same-size edit within one
        # filesystem timestamp tick.
        digest = hashlib.sha256()
        for path in paths:
            digest.update(str(path.relative_to(root)).replace("\\", "/").encode())
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
        value = f"sha256:{digest.hexdigest()}"
        type(self)._RULESET_FINGERPRINT_CACHE[cache_key] = value
        return value

    def run(
        self,
        file_path: str,
        file_format: str,
        file_sha256: str | None = None,
    ) -> CapaResult:
        """Run capa on one file.

        Only PE and ELF formats are supported. Returns an unsupported_input
        result for other formats without attempting execution.
        """
        result = CapaResult(
            status=CapaStatus.DISABLED,
            file_path=file_path,
            file_format=file_format,
            file_sha256=file_sha256,
        )

        # Format check first: input compatibility is independent of whether the
        # optional integration is enabled or installed.
        if not self.is_format_supported(file_format):
            result.status = CapaStatus.UNSUPPORTED_INPUT
            result.limitations.append(
                f"capa does not support {file_format} format; only PE and ELF are supported"
            )
            return result

        if not self.enabled:
            result.status = CapaStatus.DISABLED
            result.error = "CAPA integration is disabled"
            result.limitations.append("capa disabled; capability analysis skipped")
            return result

        # Validate the sample before probing optional external tooling. A missing
        # or non-regular input is an input error regardless of whether CAPA is
        # installed; do not let executable availability mask the real cause.
        sample = Path(file_path).expanduser()
        try:
            sample = sample.resolve(strict=True)
        except OSError:
            result.status = CapaStatus.ERROR
            result.error = "capa sample path does not exist"
            result.limitations.append("sample unavailable at capa execution time")
            return result
        if not sample.is_file():
            result.status = CapaStatus.ERROR
            result.error = "capa sample path is not a regular file"
            result.limitations.append("sample unavailable at capa execution time")
            return result

        # Binary availability is checked only after the input is known to exist.
        if not self.is_available():
            result.status = CapaStatus.EXTERNAL_SERVICE_UNAVAILABLE
            result.error = "capa binary not found"
            result.limitations.append("capa not installed; capability analysis skipped")
            return result

        if not self.is_rules_ready():
            result.status = CapaStatus.NOT_CONFIGURED
            result.error = "capa rules are not configured: rules directory missing or empty"
            result.limitations.append(
                "capa rules unavailable; capability analysis skipped"
            )
            return result

        # Execute capa with isolated constraints.
        try:
            try:
                result = self._execute_capa(
                    str(sample), file_sha256, file_format=file_format
                )
            except TypeError as exc:
                # Test doubles written before the format hint only accept the
                # two-positional-argument signature.
                if "file_format" not in str(exc):
                    raise
                result = self._execute_capa(str(sample), file_sha256)
        except Exception as exc:  # noqa: BLE001
            result.status = CapaStatus.ERROR
            result.error = type(exc).__name__
            result.limitations.append("capa execution failed")

        # _execute_capa builds a fresh result; keep the caller's format and
        # digest so the evidence names what was actually scanned.
        result.file_format = file_format
        result.file_sha256 = result.file_sha256 or file_sha256
        return result

    def _capture_process_output(
        self, proc: subprocess.Popen[bytes]
    ) -> tuple[str, str, bool, bool]:
        """Drain child pipes while retaining at most max_output_bytes total.

        communicate() buffers all output before it returns, making a post-hoc
        size check ineffective. Dedicated drain threads keep both pipes moving
        while a shared byte budget caps retained memory. Excess bytes are
        discarded, but draining continues until process exit or timeout.
        """
        stdout_stream = getattr(proc, "stdout", None)
        stderr_stream = getattr(proc, "stderr", None)

        # Compatibility for lightweight Popen test doubles. A real Popen
        # launched below always supplies both byte pipes.
        if stdout_stream is None or stderr_stream is None:
            try:
                stdout, stderr = proc.communicate(timeout=self.timeout_seconds)
                stdout_text = (
                    stdout.decode("utf-8", errors="replace")
                    if isinstance(stdout, bytes)
                    else str(stdout or "")
                )
                stderr_text = (
                    stderr.decode("utf-8", errors="replace")
                    if isinstance(stderr, bytes)
                    else str(stderr or "")
                )
                exceeded = (
                    len(stdout_text.encode("utf-8"))
                    + len(stderr_text.encode("utf-8"))
                    > self.max_output_bytes
                )
                return stdout_text, stderr_text, exceeded, False
            except subprocess.TimeoutExpired:
                self._kill_process_tree(proc)
                try:
                    proc.communicate(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass
                return "", "", False, True

        retained: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
        retained_bytes = 0
        output_exceeded = False
        lock = threading.Lock()
        output_limit = max(0, int(self.max_output_bytes))

        def drain(name: str, stream: BinaryIO) -> None:
            nonlocal retained_bytes, output_exceeded
            while True:
                chunk = stream.read(64 * 1024)
                if not chunk:
                    break
                with lock:
                    remaining = max(0, output_limit - retained_bytes)
                    if remaining:
                        captured = chunk[:remaining]
                        retained[name].append(captured)
                        retained_bytes += len(captured)
                    if len(chunk) > remaining:
                        output_exceeded = True

        readers = [
            threading.Thread(
                target=drain,
                args=("stdout", stdout_stream),
                name="malguard-capa-stdout",
                daemon=True,
            ),
            threading.Thread(
                target=drain,
                args=("stderr", stderr_stream),
                name="malguard-capa-stderr",
                daemon=True,
            ),
        ]
        for reader in readers:
            reader.start()

        timed_out = False
        try:
            proc.wait(timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_process_tree(proc)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass

        # Bounded joins prevent shutdown hangs if a descendant unexpectedly
        # keeps a pipe descriptor open after its parent exits.
        for reader in readers:
            reader.join(timeout=5.0)

        for stream in (stdout_stream, stderr_stream):
            try:
                stream.close()
            except OSError:
                pass

        stdout_text = b"".join(retained["stdout"]).decode("utf-8", errors="replace")
        stderr_text = b"".join(retained["stderr"]).decode("utf-8", errors="replace")
        return stdout_text, stderr_text, output_exceeded, timed_out

    @staticmethod
    def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
        """Kill capa and all descendants, falling back to the direct child."""
        try:
            parent = psutil.Process(proc.pid)
            for child in parent.children(recursive=True):
                try:
                    child.kill()
                except psutil.Error:
                    pass
            parent.kill()
        except psutil.Error:
            try:
                proc.kill()
            except OSError:
                pass

    def _execute_capa(
        self,
        file_path: str,
        file_sha256: str | None = None,
        *,
        file_format: str | None = None,
    ) -> CapaResult:
        """Execute capa binary with isolated constraints.

        Uses argument arrays (never shell=True), a restricted working
        directory, timeout, and output-size limits.

        On timeout, the entire process tree (capa.exe plus any Java child
        processes it spawned) is killed so the parent can regain control
        instead of blocking forever on ``Popen.communicate()``.
        """
        start = time.time()

        # Build argument array - never shell=True.
        cmd = [
            self.capa_binary,
            "--json",
            "--quiet",
        ]
        normalised_format = str(file_format or "").strip().lower()
        if normalised_format == "pe":
            # Bundled capa v10 accepts explicit PE/Windows selection. ELF needs
            # both its format and OS (auto-detection refuses minimal ELF).
            cmd.extend(("--format", "pe", "--os", "windows"))
        elif normalised_format == "elf":
            cmd.extend(("--format", "elf", "--os", "linux"))
        if self.rules_dir:
            cmd.extend(("-r", self.rules_dir))
        cmd.append(file_path)

        # Restricted environment: only the variables capa needs to run.
        env = self._restricted_environment()

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.work_dir,
                env=env,
            )
        except FileNotFoundError:
            return CapaResult(
                status=CapaStatus.EXTERNAL_SERVICE_UNAVAILABLE,
                file_path=file_path,
                error="capa binary not found at execution time",
                limitations=["capa binary missing"],
                diagnostics={
                    "binary_available": False,
                    "capa_binary": Path(str(self.capa_binary)).name,
                    "invocation": [
                        Path(str(self.capa_binary)).name,
                        "--json",
                        "--quiet",
                    ],
                },
            )

        stdout, stderr, output_exceeded, timed_out = self._capture_process_output(proc)
        runtime_ms = (time.time() - start) * 1000

        if timed_out:
            return CapaResult(
                status=CapaStatus.TIMEOUT,
                file_path=file_path,
                error=f"capa timed out after {self.timeout_seconds}s",
                runtime_ms=round(runtime_ms, 2),
                limitations=["capa execution timed out"],
                diagnostics={
                    "exit_code": proc.returncode,
                    "timed_out": True,
                    "timeout_seconds": self.timeout_seconds,
                    "stdout_excerpt": _bounded_diagnostic(stdout),
                    "stderr_excerpt": _bounded_diagnostic(stderr),
                },
            )

        if output_exceeded:
            return CapaResult(
                status=CapaStatus.ERROR,
                file_path=file_path,
                error="capa output exceeded size limit",
                runtime_ms=round(runtime_ms, 2),
                limitations=["capa output truncated: too large"],
                diagnostics={
                    "exit_code": proc.returncode,
                    "output_exceeded": True,
                },
            )

        if proc.returncode != 0:
            return CapaResult(
                status=CapaStatus.ERROR,
                file_path=file_path,
                error=f"capa exited with code {proc.returncode}",
                runtime_ms=round(runtime_ms, 2),
                limitations=["capa non-zero exit code"],
                diagnostics={
                    "exit_code": proc.returncode,
                    "stderr_excerpt": _bounded_diagnostic(stderr),
                    "stdout_excerpt": _bounded_diagnostic(stdout),
                },
            )

        # Parse JSON output.
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            return CapaResult(
                status=CapaStatus.ERROR,
                file_path=file_path,
                error=f"capa output is not valid JSON: {exc}",
                runtime_ms=round(runtime_ms, 2),
                limitations=["capa output parse error"],
                diagnostics={
                    "exit_code": proc.returncode,
                    "stdout_excerpt": _bounded_diagnostic(stdout),
                    "stderr_excerpt": _bounded_diagnostic(stderr),
                },
            )
        if not isinstance(data, dict):
            return CapaResult(
                status=CapaStatus.ERROR,
                file_path=file_path,
                error="capa output is not valid JSON: expected a JSON object",
                runtime_ms=round(runtime_ms, 2),
                limitations=["capa output parse error"],
                diagnostics={
                    "exit_code": proc.returncode,
                    "stdout_excerpt": _bounded_diagnostic(stdout),
                    "stderr_excerpt": _bounded_diagnostic(stderr),
                },
            )

        # Extract metadata.
        meta = data.get("meta", {})
        rules = data.get("rules", {})
        if not isinstance(meta, dict) or not isinstance(rules, dict):
            return CapaResult(
                status=CapaStatus.ERROR,
                file_path=file_path,
                error="capa output is not valid JSON: unexpected meta/rules shape",
                runtime_ms=round(runtime_ms, 2),
                limitations=["capa output parse error"],
                diagnostics={
                    "exit_code": proc.returncode,
                    "stdout_excerpt": _bounded_diagnostic(stdout),
                    "stderr_excerpt": _bounded_diagnostic(stderr),
                },
            )

        capa_version = meta.get("version", "unknown")
        ruleset_version = self._ruleset_fingerprint()

        matches: list[CapaMatch] = []
        for rule_id, rule_data in rules.items():
            if not isinstance(rule_data, dict):
                continue
            rule_meta = rule_data.get("meta")
            if not isinstance(rule_meta, dict):
                rule_meta = {}
            attack_refs = [
                str(a["id"])
                for a in rule_meta.get("attack", [])
                if isinstance(a, dict) and a.get("id")
            ]
            mbc_refs = [
                str(m["id"])
                for m in rule_meta.get("mbc", [])
                if isinstance(m, dict) and m.get("id")
            ]
            scopes = rule_meta.get("scopes")
            scope = scopes.get("static") if isinstance(scopes, dict) else None
            rule_matches = rule_data.get("matches")
            matches.append(
                CapaMatch(
                    rule_name=rule_meta.get("name") or rule_id,
                    namespace=rule_meta.get("namespace"),
                    capability_description=rule_meta.get("description") or None,
                    mbc_references=mbc_refs,
                    attck_references=attack_refs,
                    scope=scope,
                    match_details={
                        "match_count": len(rule_matches)
                        if isinstance(rule_matches, list)
                        else 0
                    },
                )
            )

        status = (
            CapaStatus.COMPLETED_WITH_FINDINGS
            if matches
            else CapaStatus.COMPLETED_NO_FINDINGS
        )

        return CapaResult(
            status=status,
            file_path=file_path,
            file_sha256=file_sha256,
            capa_version=capa_version,
            ruleset_version=ruleset_version,
            matches=matches,
            runtime_ms=round(runtime_ms, 2),
            diagnostics={
                "exit_code": proc.returncode,
                "capa_version": capa_version,
                "stderr_excerpt": _bounded_diagnostic(stderr),
            },
        )


__all__ = [
    "CapaStatus",
    "CapaMatch",
    "CapaResult",
    "CapaRunner",
]
