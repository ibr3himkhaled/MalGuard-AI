"""Similarity fingerprinting for cross-analysis sample comparison.

Produces format-aware fingerprints for analyzed samples so that structurally
related files can be discovered even when their SHA-256 hashes differ.

Three algorithms are supported:

* ``sha256_exact`` -- SHA-256 of the file bytes. Exact match only; two samples
  with the same fingerprint are byte-identical.
* ``simhash`` -- a locality-sensitive hash over the sample's feature vector.
  Samples with similar feature profiles produce similar SimHash values; the
  Hamming distance between two fingerprints is a similarity measure.
* ``tlsh`` -- TLSH hash of the file bytes, used only when the optional third
  party ``tlsh`` package is installed. Never a hard dependency.

Fingerprints are intentionally small derived summaries: they never contain
file content and can be safely stored and shared.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

logger = __import__("malguard.common.utils.logger", fromlist=["get_logger"]).get_logger(
    "similarity"
)

#: Bit width of the SimHash fingerprint. 64 bits gives a good balance between
#: discrimination and collision resistance for locality-sensitive hashing.
SIMHASH_BITS = 64

#: Similarity threshold for SimHash matches. Two samples with a normalized
#: similarity at or above this value are considered similar. Tuned so that
#: genuinely different files rarely collide while modified/repacked samples
#: usually match.
SIMHASH_SIMILARITY_THRESHOLD = 0.85

#: Maximum number of features hashed into a SimHash. Features beyond this are
#: dropped to keep fingerprint computation bounded.
MAX_SIMHASH_FEATURES = 200


def _feature_hash(feature_name: str, feature_value: Any) -> int:
    """Hash one feature into a signed integer for SimHash accumulation."""
    payload = f"{feature_name}:{feature_value}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(payload).digest()[:8], "little", signed=True)


def simhash(features: dict[str, Any], bits: int = SIMHASH_BITS) -> str:
    """Compute a SimHash fingerprint from a feature dictionary.

    Each feature is hashed into a signed integer; its set bits contribute
    positively and unset bits negatively to an accumulator. The sign of each
    accumulator position becomes one bit of the fingerprint.

    Returns a lowercase hex string of ``ceil(bits / 4)`` characters.
    """
    if not features:
        return "0" * ((bits + 3) // 4)

    accum = [0] * bits
    count = 0
    for name, value in features.items():
        if count >= MAX_SIMHASH_FEATURES:
            break
        count += 1
        h = _feature_hash(name, value)
        for i in range(bits):
            if h & (1 << i):
                accum[i] += 1
            else:
                accum[i] -= 1

    result = 0
    for i in range(bits):
        if accum[i] >= 0:
            result |= 1 << i

    return format(result, f"0{(bits + 3) // 4}x")


def simhash_similarity(fp1: str, fp2: str, bits: int = SIMHASH_BITS) -> float:
    """Normalized similarity between two SimHash fingerprints in ``[0, 1]``.

    Computed as ``1 - hamming_distance / bits``. A value of 1.0 means the
    fingerprints are identical; 0.0 means they differ in every bit.
    """
    if not fp1 or not fp2:
        return 0.0
    try:
        n1 = int(fp1, 16)
        n2 = int(fp2, 16)
    except ValueError:
        return 0.0
    distance = bin(n1 ^ n2).count("1")
    return 1.0 - (distance / bits)


def sha256_fingerprint(data: bytes) -> str:
    """SHA-256 of the file bytes. Exact match only."""
    return hashlib.sha256(data).hexdigest()


@dataclass
class FingerprintResult:
    """One fingerprint result for a sample."""

    algorithm: str
    algorithm_version: str
    fingerprint_value: str
    similarity_threshold: float | None
    feature_summary: dict[str, Any]


@dataclass
class SimilarityMatch:
    """One similar sample found by a pivot search."""

    sample_sha256: str
    analysis_id: str | None
    file_type: str
    file_subtype: str | None
    algorithm: str
    similarity: float
    evidence_id: str | None
    first_observed: str | None


class SimilarityFingerprinter:
    """Generates similarity fingerprints for analyzed samples.

    The fingerprinter is format-agnostic: it works on the sample's raw bytes
    and on the feature vector produced by the analyzer. Different algorithms
    are suited to different use cases:

    * ``sha256_exact`` -- for finding byte-identical resubmissions.
    * ``simhash`` -- for finding structurally similar files (repacks, variants).
    * ``tlsh`` -- for content-similarity matching, when available.
    """

    def __init__(self) -> None:
        self._tlsh_available = self._check_tlsh()

    @staticmethod
    def _check_tlsh() -> bool:
        """Whether the optional ``tlsh`` package is installed."""
        try:
            import tlsh  # noqa: F401 - availability check only

            return True
        except ImportError:
            return False

    def fingerprint(
        self,
        *,
        data: bytes,
        features: dict[str, Any] | None = None,
        file_type: str = "",
        file_subtype: str | None = None,
    ) -> list[FingerprintResult]:
        """Generate fingerprints for one sample under all applicable algorithms.

        Always produces ``sha256_exact`` and ``simhash``. Produces ``tlsh``
        only when the optional ``tlsh`` package is installed.

        ``features`` is the analyzer's feature vector, used by SimHash.
        ``data`` is the raw file bytes, used by SHA-256 and TLSH.
        """
        results: list[FingerprintResult] = []

        # SHA-256 exact -- always available.
        results.append(
            FingerprintResult(
                algorithm="sha256_exact",
                algorithm_version="1.0",
                fingerprint_value=sha256_fingerprint(data),
                similarity_threshold=None,
                feature_summary={},
            )
        )

        # SimHash over features -- always available.
        sim_value = simhash(features or {})
        results.append(
            FingerprintResult(
                algorithm="simhash",
                algorithm_version=f"1.0 ({SIMHASH_BITS}bit)",
                fingerprint_value=sim_value,
                similarity_threshold=SIMHASH_SIMILARITY_THRESHOLD,
                feature_summary=self._summarize_features(features or {}),
            )
        )

        # TLSH -- optional, only when installed.
        if self._tlsh_available:
            try:
                import tlsh

                tlsh_hash = tlsh.hash(data)
                if tlsh_hash:
                    results.append(
                        FingerprintResult(
                            algorithm="tlsh",
                            algorithm_version="1.0",
                            fingerprint_value=tlsh_hash,
                            similarity_threshold=None,
                            feature_summary={},
                        )
                    )
            except Exception:  # noqa: BLE001 - TLSH is best-effort
                logger.exception("TLSH fingerprinting failed")

        return results

    @staticmethod
    def _summarize_features(features: dict[str, Any]) -> dict[str, Any]:
        """Produce a bounded summary of salient features for the UI.

        Only scalar values are included; complex values are truncated or
        dropped. The summary is used to explain *why* two samples are similar
        without re-hydrating the full feature vector.
        """
        summary: dict[str, Any] = {}
        for name, value in list(features.items())[:30]:
            if isinstance(value, (str, int, float, bool)) and value not in (
                "",
                0,
                0.0,
                False,
            ):
                summary[name] = value
            elif isinstance(value, list) and value:
                summary[name] = value[:5]
        return summary


class SimilarityStore:
    """CRUD and query operations for the sample fingerprint index.

    All reads are ownership-scoped: a principal only observes fingerprints
    from samples they may access, so an analyst never discovers another
    user's sample through similarity search.
    """

    def __init__(self) -> None:
        self.fingerprinter = SimilarityFingerprinter()

    # ------------------------------------------------------------------ indexing

    def index_fingerprints(
        self,
        *,
        sample_sha256: str,
        analysis_id: str | None,
        file_type: str,
        file_subtype: str | None,
        data: bytes,
        features: dict[str, Any] | None = None,
    ) -> int:
        """Index fingerprints for one sample.

        Idempotent: existing rows for this (sample, algorithm) pair are
        replaced, so re-indexing never creates duplicates. Returns the number
        of fingerprint rows written.
        """
        from malguard.db.models.sample_fingerprint import SampleFingerprint
        from malguard.db.session import session_scope

        results = self.fingerprinter.fingerprint(
            data=data,
            features=features,
            file_type=file_type,
            file_subtype=file_subtype,
        )

        with session_scope() as db:
            from sqlalchemy import delete

            db.execute(
                delete(SampleFingerprint).where(
                    SampleFingerprint.sample_sha256 == sample_sha256
                )
            )
            count = 0
            for r in results:
                db.add(
                    SampleFingerprint(
                        sample_sha256=sample_sha256,
                        analysis_id=analysis_id,
                        file_type=file_type,
                        file_subtype=file_subtype,
                        algorithm=r.algorithm,
                        algorithm_version=r.algorithm_version,
                        fingerprint_value=r.fingerprint_value,
                        feature_summary=r.feature_summary,
                        similarity_threshold=r.similarity_threshold,
                    )
                )
                count += 1
            db.flush()
            return count

    # ------------------------------------------------------------------ pivot search

    def find_similar(
        self,
        *,
        sample_sha256: str,
        owner_user_id: str | None = None,
        include_all: bool = False,
        file_type: str | None = None,
        algorithm: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Find samples similar to ``sample_sha256``.

        Uses the ``sha256_exact`` fingerprint for exact matching and the
        ``simhash`` fingerprint for similarity matching. Results are
        ownership-scoped and paginated.
        """
        from malguard.db.models.analysis import Analysis
        from malguard.db.models.sample_fingerprint import SampleFingerprint
        from malguard.db.session import session_scope

        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))

        with session_scope() as db:
            # Find the seed sample's fingerprints.
            seed_fps = (
                db.execute(
                    __import__("sqlalchemy", fromlist=["select"]).select(
                        SampleFingerprint
                    ).where(SampleFingerprint.sample_sha256 == sample_sha256)
                )
                .scalars()
                .all()
            )
            if not seed_fps:
                return {
                    "sample_sha256": sample_sha256,
                    "total": 0,
                    "offset": offset,
                    "limit": limit,
                    "has_more": False,
                    "matches": [],
                    "algorithm": algorithm or "sha256_exact",
                }

            # Use sha256_exact for exact matching (highest confidence).
            exact_fp = next(
                (fp for fp in seed_fps if fp.algorithm == "sha256_exact"), None
            )
            sim_fp = next(
                (fp for fp in seed_fps if fp.algorithm == "simhash"), None
            )

            from sqlalchemy import or_, select

            # Build ownership scope for the sample's analyses.
            from malguard.db.models.user import User

            scope: list = []
            if include_all and owner_user_id is not None:
                pass  # admin sees all
            elif owner_user_id is not None:
                mine = select(User.id).where(User.external_id == owner_user_id)
                scope = [
                    or_(
                        Analysis.owner_id.in_(mine),
                        Analysis.owner_id.is_(None),
                    )
                ]
            else:
                scope = [Analysis.owner_id.is_(None)]

            matches: list[dict[str, Any]] = []
            seen_sha256: set[str] = {sample_sha256}

            # Exact matches first (same sha256_exact fingerprint).
            if exact_fp is not None:
                exact_rows = (
                    db.execute(
                        select(SampleFingerprint)
                        .join(
                            Analysis,
                            Analysis.external_id == SampleFingerprint.analysis_id,
                        )
                        .where(
                            SampleFingerprint.algorithm == "sha256_exact",
                            SampleFingerprint.fingerprint_value == exact_fp.fingerprint_value,
                            SampleFingerprint.sample_sha256 != sample_sha256,
                            *scope,
                        )
                        .order_by(SampleFingerprint.created_at.desc())
                    )
                    .scalars()
                    .unique()
                    .all()
                )
                for row in exact_rows:
                    if row.sample_sha256 in seen_sha256:
                        continue
                    seen_sha256.add(row.sample_sha256)
                    matches.append(
                        self._match_row_to_dict(db, row, 1.0)
                    )

            # Similar matches via SimHash.
            if sim_fp is not None and len(matches) < limit:
                sim_rows = (
                    db.execute(
                        select(SampleFingerprint)
                        .join(
                            Analysis,
                            Analysis.external_id == SampleFingerprint.analysis_id,
                        )
                        .where(
                            SampleFingerprint.algorithm == "simhash",
                            *scope,
                        )
                    )
                    .scalars()
                    .unique()
                    .all()
                )
                for row in sim_rows:
                    if row.sample_sha256 in seen_sha256:
                        continue
                    sim = simhash_similarity(
                        sim_fp.fingerprint_value, row.fingerprint_value
                    )
                    if sim >= (sim_fp.similarity_threshold or 0.0):
                        seen_sha256.add(row.sample_sha256)
                        matches.append(
                            self._match_row_to_dict(db, row, sim)
                        )

            # Sort by similarity descending.
            matches.sort(key=lambda m: m["similarity"], reverse=True)
            total = len(matches)
            page = matches[offset : offset + limit]

            return {
                "sample_sha256": sample_sha256,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(page) < total,
                "matches": page,
                "algorithm": "sha256_exact+simhash",
            }

    @staticmethod
    def _match_row_to_dict(
        db: Any, row: Any, similarity: float
    ) -> dict[str, Any]:
        from sqlalchemy import select

        from malguard.db.models.analysis import Analysis
        from malguard.db.models.file_sample import FileSample

        analysis_row = (
            db.execute(select(Analysis).where(Analysis.external_id == row.analysis_id))
            .scalars()
            .first()
        )
        sample_row = None
        if analysis_row is not None:
            sample_row = (
                db.execute(
                    select(FileSample).where(FileSample.sha256 == analysis_row.file_sample_id)
                )
                .scalars()
                .first()
            )

        return {
            "sample_sha256": row.sample_sha256,
            "analysis_id": row.analysis_id,
            "file_type": row.file_type,
            "file_subtype": row.file_subtype,
            "algorithm": row.algorithm,
            "similarity": round(similarity, 4),
            "evidence_id": None,
            "first_observed": row.created_at.isoformat()
            if row.created_at
            else None,
            "file_name": sample_row.file_name if sample_row else None,
            "file_size": sample_row.file_size if sample_row else None,
            "sha256": sample_row.sha256 if sample_row else None,
        }

    # ------------------------------------------------------------------ clustering

    def clusters(
        self,
        *,
        owner_user_id: str | None = None,
        include_all: bool = False,
        file_type: str | None = None,
        min_cluster_size: int = 2,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Find clusters of similar samples via connected components.

        Samples are nodes; edges exist when two samples share a
        ``sha256_exact`` fingerprint or have a SimHash similarity at or above
        the threshold. Connected components form clusters.

        Returns clusters sorted by size descending, bounded by ``limit``.
        """
        from sqlalchemy import or_, select

        from malguard.db.models.analysis import Analysis
        from malguard.db.models.sample_fingerprint import SampleFingerprint
        from malguard.db.models.user import User
        from malguard.db.session import session_scope

        with session_scope() as db:
            scope: list = []
            if include_all and owner_user_id is not None:
                pass
            elif owner_user_id is not None:
                mine = select(User.id).where(User.external_id == owner_user_id)
                scope = [
                    or_(
                        Analysis.owner_id.in_(mine),
                        Analysis.owner_id.is_(None),
                    )
                ]
            else:
                scope = [Analysis.owner_id.is_(None)]

            if file_type:
                scope.append(Analysis.file_type == file_type)

            # Gather all fingerprint rows for accessible samples.
            rows = (
                db.execute(
                    select(SampleFingerprint)
                    .join(
                        Analysis,
                        Analysis.external_id == SampleFingerprint.analysis_id,
                    )
                    .where(*scope)
                )
                .scalars()
                .unique()
                .all()
            )

            # Build connected components via Union-Find over simhash similarity.
            parent: dict[str, str] = {}

            def find(x: str) -> str:
                while parent[x] != x:
                    parent[x] = parent[parent[x]]
                    x = parent[x]
                return x

            def union(a: str, b: str) -> None:
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[rb] = ra

            # Initialize each sample as its own component.
            sample_to_fps: dict[str, list[Any]] = {}
            for row in rows:
                if row.sample_sha256 not in sample_to_fps:
                    sample_to_fps[row.sample_sha256] = []
                    parent[row.sample_sha256] = row.sample_sha256
                sample_to_fps[row.sample_sha256].append(row)

            # Union samples that share an exact fingerprint.
            exact_groups: dict[str, list[str]] = {}
            for sha256, fps in sample_to_fps.items():
                for fp in fps:
                    if fp.algorithm == "sha256_exact":
                        exact_groups.setdefault(fp.fingerprint_value, []).append(
                            sha256
                        )
            for members in exact_groups.values():
                if len(members) > 1:
                    for m in members[1:]:
                        union(members[0], m)

            # Union samples with similar SimHash fingerprints.
            sim_rows = [
                row
                for row in rows
                if row.algorithm == "simhash"
            ]
            for i in range(len(sim_rows)):
                for j in range(i + 1, len(sim_rows)):
                    r1, r2 = sim_rows[i], sim_rows[j]
                    if r1.sample_sha256 == r2.sample_sha256:
                        continue
                    sim = simhash_similarity(
                        r1.fingerprint_value, r2.fingerprint_value
                    )
                    if sim >= (r1.similarity_threshold or 0.0):
                        union(r1.sample_sha256, r2.sample_sha256)

            # Group by component root.
            components: dict[str, list[str]] = {}
            for sha256 in parent:
                root = find(sha256)
                components.setdefault(root, []).append(sha256)

            # Build cluster dicts, filter by min size, sort by size.
            clusters: list[dict[str, Any]] = []
            for members in components.values():
                if len(members) < min_cluster_size:
                    continue
                member_details = []
                for sha256 in members:
                    fps = sample_to_fps.get(sha256, [])
                    fp = fps[0] if fps else None
                    member_details.append(
                        {
                            "sample_sha256": sha256,
                            "file_type": fp.file_type if fp else None,
                            "file_subtype": fp.file_subtype if fp else None,
                            "algorithm": fp.algorithm if fp else None,
                        }
                    )
                clusters.append(
                    {
                        "cluster_id": members[0],
                        "sample_count": len(members),
                        "members": member_details,
                    }
                )

            clusters.sort(key=lambda c: c["sample_count"], reverse=True)
            return clusters[:limit]


similarity_store = SimilarityStore()
