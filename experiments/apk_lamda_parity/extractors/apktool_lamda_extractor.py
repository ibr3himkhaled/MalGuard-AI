"""Official LAMDA APK extraction backend using apktool 2.9.3.

This module reproduces the official LAMDA feature extraction pipeline
(apktool decode + SmaliFeatures token extraction) as an isolated experimental
backend. It co-exists with the existing Androguard-based adapter and is NOT
wired into any production code path.

Flow:
  APK -> Security Validation -> apktool decode ->
  AndroidManifest.xml + Smali -> Official LAMDA SmaliFeatures extractor ->
  Tokens -> Existing LamdaVectorizer -> 4,561-dim binary vector

Security:
  - All APKs treated as untrusted input
  - APK size, ZIP entry count, decompressed size limits enforced
  - apktool invoked via argument array (no shell=True)
  - Unique temp dir per sample, cleaned up on success and failure
  - No APK execution or installation
  - subprocess timeout with child-process cleanup
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import numpy as np

# ---------------------------------------------------------------------------
# Import official LAMDA extractor classes from sources/
# ---------------------------------------------------------------------------
_SOURCES_DIR = Path(__file__).resolve().parents[1] / "sources"
sys.path.insert(0, str(_SOURCES_DIR))

from extractor import (  # noqa: E402
    PScoutMapping,
    SmaliFeatures,
)

# ---------------------------------------------------------------------------
# Import existing vectorizer and limits from the experimental package
# ---------------------------------------------------------------------------
if getattr(sys, "frozen", False):
    _PACKAGE_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    _PACKAGE_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_PACKAGE_ROOT))

from experiments.apk_lamda_parity.security.limits import (  # noqa: E402
    DEFAULT_LIMITS,
    ApkSecurityLimits,
)
from experiments.apk_lamda_parity.vectorizers.lamda_vectorizer import (  # noqa: E402
    LamdaVectorizer,
)

# Official LAMDA apktool version (pinned)
APKTOOL_VERSION = "2.9.3"
APKTOOL_JAR = _SOURCES_DIR.parent / "tools" / "apktool.jar"


def _java_executable() -> str:
    """Return a Java executable that actually starts.

    The ``java`` on PATH is not always usable: Oracle's launcher shim can point
    at a JRE that was moved or deleted and then dies at startup without a
    message (Windows exit code 0xC0000409). Probe each candidate with
    ``-version`` so a broken install is skipped instead of becoming an opaque
    apktool failure.
    """
    suffix = "java.exe" if os.name == "nt" else "java"

    def candidates():
        for value in (os.environ.get("MALGUARD_JAVA"),):
            if value:
                yield value
        home = os.environ.get("JAVA_HOME")
        if home:
            yield str(Path(home) / "bin" / suffix)
        # Packaged builds may ship a private runtime next to the executable.
        for root in (
            Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent)),
            Path(sys.executable).resolve().parent,
        ):
            yield str(root / "jre" / "bin" / suffix)
        found = shutil.which("java")
        if found:
            yield found
        # Common developer installs, newest first, used only as last resort.
        patterns = [
            (Path.home(), f".jdks/*/bin/{suffix}"),
            (
                Path(os.environ.get("LOCALAPPDATA", Path.home())),
                f"Programs/*/*/bin/{suffix}",
            ),
        ]
        if os.name == "nt":
            patterns += [
                (Path(r"C:\Program Files"), f"Java/*/bin/{suffix}"),
                (Path(r"C:\Program Files"), f"Eclipse Adoptium/*/bin/{suffix}"),
                (Path(r"C:\Program Files"), f"Microsoft/jdk*/bin/{suffix}"),
            ]
        for base, name in patterns:
            for path in sorted(base.glob(name), reverse=True):
                yield str(path)

    for path in candidates():
        try:
            proc = subprocess.run(
                [path, "-version"],
                capture_output=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0:
            return path

    raise RuntimeError(
        "no usable Java runtime found; install a JRE/JDK (8 or newer) or set "
        "MALGUARD_JAVA to java.exe"
    )

# Token output order (matches official extractor.py extract_features_from_apk)
_TOKEN_CATEGORIES = [
    "RequestedPermissionList",
    "ActivityList",
    "ServiceList",
    "BroadcastReceiverList",
    "HardwareComponentsList",
    "IntentFilterList",
    "UsedPermissionsList",
    "RestrictedApiList",
    "SuspiciousApiList",
    "URLDomainList",
]


@dataclass(frozen=True)
class ApktoolFeatureResult:
    """Result of LAMDA feature extraction via apktool backend."""

    vector: np.ndarray  # shape (4561,), float32, binary
    tokens: list[str]  # extracted LAMDA tokens (unique, sorted per category)
    feature_indices: list[int]  # sorted selected feature indices
    feature_names: list[str]  # feat_0..feat_4560
    n_tokens: int
    n_features: int  # always 4561
    apk_sha256: str
    extraction_ok: bool
    error_message: str | None = None
    apktool_version: str | None = None
    decode_seconds: float | None = None
    extract_seconds: float | None = None


class ApktoolLamdaExtractor:
    """Official LAMDA feature extraction backend using apktool 2.9.3."""

    def __init__(
        self,
        mapping_path: Path,
        pscout_mapping_path: Path,
        vocabulary_path: Path | None = None,
        apktool_jar: Path | None = None,
        limits: ApkSecurityLimits | None = None,
    ):
        self.limits = limits or DEFAULT_LIMITS
        self.vectorizer = LamdaVectorizer(mapping_path, vocabulary_path)
        self.pscout_mapping = PScoutMapping(pscout_path=str(pscout_mapping_path))
        self.apktool_jar = apktool_jar or APKTOOL_JAR
        self.apktool_version = APKTOOL_VERSION

    # ------------------------------------------------------------------
    # Security validation
    # ------------------------------------------------------------------
    def _validate_apk_file(self, apk_path: Path) -> None:
        if not apk_path.is_file():
            raise ValueError(f"APK file not found: {apk_path}")

        if apk_path.suffix.lower() not in self.limits.allowed_extensions:
            raise ValueError(f"Invalid extension {apk_path.suffix}; expected .apk")

        file_size = apk_path.stat().st_size
        if file_size == 0:
            raise ValueError("APK file is empty")
        if file_size > self.limits.max_file_size:
            raise ValueError(
                f"APK too large: {file_size} bytes > {self.limits.max_file_size}"
            )

        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                entries = zf.infolist()
                if len(entries) > self.limits.max_zip_entries:
                    raise ValueError(
                        f"Too many ZIP entries: {len(entries)} > {self.limits.max_zip_entries}"
                    )
                total_decompressed = 0
                for entry in entries:
                    name = entry.filename
                    for pattern in self.limits.blocked_path_patterns:
                        if pattern in name:
                            raise ValueError(
                                f"Blocked path pattern in ZIP entry: {name}"
                            )
                    if name.lower().endswith((".zip", ".apk", ".jar")):
                        raise ValueError(f"Nested archive not allowed: {name}")
                    total_decompressed += entry.file_size
                    if entry.file_size > self.limits.max_single_entry_size:
                        raise ValueError(
                            "ZIP entry too large: "
                            + f"{entry.file_size} > {self.limits.max_single_entry_size}"
                        )
                if total_decompressed > self.limits.max_decompressed_size:
                    raise ValueError(
                        "Total decompressed size too large: "
                        + f"{total_decompressed} > {self.limits.max_decompressed_size}"
                    )
        except zipfile.BadZipFile as exc:
            raise ValueError(f"Malformed ZIP archive: {exc}") from exc

    def _compute_sha256(self, apk_path: Path) -> str:
        h = hashlib.sha256()
        with open(apk_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    # ------------------------------------------------------------------
    # apktool invocation
    # ------------------------------------------------------------------
    def _run_apktool(self, apk_path: Path, output_dir: Path) -> float:
        """Run apktool decode as a subprocess. Returns decode duration in seconds."""
        import time

        start = time.perf_counter()
        java = _java_executable()
        cmd = [
            java,
            "-jar",
            str(self.apktool_jar),
            "d",
            str(apk_path),
            "-o",
            str(output_dir),
            "--force",
            "-q",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=self.limits.parser_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                f"apktool decode timed out after "
                f"{self.limits.parser_timeout_seconds}s"
            ) from exc

        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace") if proc.stderr else ""
            detail = stderr.strip() or "no diagnostic output"
            raise RuntimeError(
                f"apktool failed with return code {proc.returncode} "
                f"(0x{proc.returncode & 0xFFFFFFFF:08X}): {detail[:500]} "
                f"[java: {java}]"
            )

        duration = time.perf_counter() - start
        return duration

    # ------------------------------------------------------------------
    # Official LAMDA token extraction (wrapping SmaliFeatures)
    # ------------------------------------------------------------------
    def _extract_tokens_from_decoded(
        self, decoded_dir: Path
    ) -> tuple[list[str], float]:
        """Run the official LAMDA SmaliFeatures extractor on a decoded APK dir.

        Returns (tokens, extract_duration_seconds).
        """
        import time

        start = time.perf_counter()

        # Bypass SmaliFeatures.__init__ (which calls PScoutMapping() with a
        # hardcoded relative path) and set attributes manually.
        sf = SmaliFeatures.__new__(SmaliFeatures)
        sf.network_address: set[str] = set()
        sf.used_permission: set[str] = set()
        sf.suspicious_apicall: set[str] = set()
        sf.restricted_apicall: set[str] = set()
        sf.required_permissions: set[str] = set()
        sf.activities: set[str] = set()
        sf.services: set[str] = set()
        sf.content_providers: set[str] = set()
        sf.broadcast_receivers: set[str] = set()
        sf.hardware_components: set[str] = set()
        sf.intent_filters: set[str] = set()
        sf.PMap = self.pscout_mapping

        # Parse AndroidManifest.xml
        manifest_path = decoded_dir / "AndroidManifest.xml"
        if manifest_path.exists():
            sf.parse_manifest(str(manifest_path))

        # Walk all smali directories (smali, smali_classes2, ... for multidex)
        for root, _dirs, files in os.walk(decoded_dir):
            for fname in files:
                if fname.endswith(".smali"):
                    smali_path = Path(root) / fname
                    try:
                        (
                            _network,
                            _used_perm,
                            _suspicious,
                            _restricted,
                        ) = sf.find_feature(str(smali_path))
                        sf.network_address.update(_network)
                        sf.used_permission.update(_used_perm)
                        sf.suspicious_apicall.update(_suspicious)
                        sf.restricted_apicall.update(_restricted)
                    except Exception:
                        # Per-file failures are non-fatal in the official pipeline
                        continue

        # Build output in official category order
        output: list[str] = []
        for perm in sorted(sf.required_permissions):
            output.append(f"RequestedPermissionList_{perm}")
        for activity in sorted(sf.activities):
            output.append(f"ActivityList_{activity}")
        for service in sorted(sf.services):
            output.append(f"ServiceList_{service}")
        for receiver in sorted(sf.broadcast_receivers):
            output.append(f"BroadcastReceiverList_{receiver}")
        for hw in sorted(sf.hardware_components):
            output.append(f"HardwareComponentsList_{hw}")
        for intent in sorted(sf.intent_filters):
            output.append(f"IntentFilterList_{intent}")
        for perm in sorted(sf.used_permission):
            output.append(f"UsedPermissionsList_{perm}")
        for api_call in sorted(sf.restricted_apicall):
            output.append(f"RestrictedApiList_{api_call}")
        for api_call in sorted(sf.suspicious_apicall):
            output.append(f"SuspiciousApiList_{api_call}")
        for url in sorted(sf.network_address):
            output.append(f"URLDomainList_{url}")

        duration = time.perf_counter() - start
        return output, duration

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------
    def extract(self, apk_path: Path) -> ApktoolFeatureResult:
        """Extract LAMDA 4,561-dim feature vector from an APK via apktool.

        All steps are static. No APK code is executed. Temporary directories
        are cleaned up after success and failure.
        """
        apk_path = Path(apk_path)

        # Security validation
        try:
            self._validate_apk_file(apk_path)
        except ValueError as exc:
            return ApktoolFeatureResult(
                vector=np.zeros(self.vectorizer.EXPECTED_FEATURE_COUNT, dtype=np.float32),
                tokens=[],
                feature_indices=[],
                feature_names=self.vectorizer.feature_names,
                n_tokens=0,
                n_features=self.vectorizer.EXPECTED_FEATURE_COUNT,
                apk_sha256="",
                extraction_ok=False,
                error_message=str(exc),
                apktool_version=self.apktool_version,
            )

        apk_sha256 = self._compute_sha256(apk_path)

        # Create unique temp dir for this sample
        temp_dir = Path(tempfile.mkdtemp(prefix=f"apktool_{apk_path.stem}_"))
        decoded_dir = temp_dir / "decoded"

        try:
            # Step 1: apktool decode
            decode_seconds = self._run_apktool(apk_path, decoded_dir)

            if not decoded_dir.exists() or not (decoded_dir / "AndroidManifest.xml").exists():
                return ApktoolFeatureResult(
                    vector=np.zeros(self.vectorizer.EXPECTED_FEATURE_COUNT, dtype=np.float32),
                    tokens=[],
                    feature_indices=[],
                    feature_names=self.vectorizer.feature_names,
                    n_tokens=0,
                    n_features=self.vectorizer.EXPECTED_FEATURE_COUNT,
                    apk_sha256=apk_sha256,
                    extraction_ok=False,
                    error_message="apktool decode did not produce AndroidManifest.xml",
                    apktool_version=self.apktool_version,
                    decode_seconds=decode_seconds,
                )

            # Step 2: Official LAMDA token extraction
            tokens, extract_seconds = self._extract_tokens_from_decoded(decoded_dir)

            # Enforce token count limit
            if len(tokens) > self.limits.max_tokens_per_apk:
                tokens = tokens[: self.limits.max_tokens_per_apk]

            # Step 3: Vectorize using existing LamdaVectorizer
            vector = self.vectorizer.tokens_to_vector(tokens)
            indices = self.vectorizer.tokens_to_indices(tokens)

            return ApktoolFeatureResult(
                vector=vector,
                tokens=tokens,
                feature_indices=indices,
                feature_names=self.vectorizer.feature_names,
                n_tokens=len(tokens),
                n_features=self.vectorizer.EXPECTED_FEATURE_COUNT,
                apk_sha256=apk_sha256,
                extraction_ok=True,
                error_message=None,
                apktool_version=self.apktool_version,
                decode_seconds=decode_seconds,
                extract_seconds=extract_seconds,
            )

        except Exception as exc:
            return ApktoolFeatureResult(
                vector=np.zeros(self.vectorizer.EXPECTED_FEATURE_COUNT, dtype=np.float32),
                tokens=[],
                feature_indices=[],
                feature_names=self.vectorizer.feature_names,
                n_tokens=0,
                n_features=self.vectorizer.EXPECTED_FEATURE_COUNT,
                apk_sha256=apk_sha256,
                extraction_ok=False,
                error_message=f"Extraction failed: {type(exc).__name__}: {exc}",
                apktool_version=self.apktool_version,
            )

        finally:
            # Clean up temp dir (success or failure)
            try:
                shutil.rmtree(temp_dir, ignore_errors=True)
            except Exception:
                pass

    def extract_batch(self, apk_paths: Sequence[Path]) -> list[ApktoolFeatureResult]:
        """Extract features from multiple APKs."""
        return [self.extract(p) for p in apk_paths]
