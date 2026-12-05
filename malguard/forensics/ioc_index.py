"""Durable cross-analysis IOC observation index.

Projects Phase 1 persistent Security Intelligence evidence
(``security_intelligence_evidence``) into a queryable index so an analyst can
pivot from one indicator to every accessible analysis, sample, and case that
references it.

The index is a *projection*, not a duplicate of the evidence payload: it stores
only the fields needed to pivot and page, plus a reference back to the source
evidence row. Indexing is idempotent -- re-indexing an analysis replaces its
observations without creating duplicates -- and every read is ownership-scoped
like the rest of the store, so an analyst never discovers another user's
analysis through an IOC.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session, selectinload

from malguard.api.analysis_store import analysis_store
from malguard.common.utils.logger import get_logger
from malguard.db.models.analysis import Analysis
from malguard.db.models.case import CaseAnalysisLink, InvestigationCase
from malguard.db.models.ioc_observation import IOC_TYPES, IOCObservation
from malguard.db.models.user import User
from malguard.db.session import session_scope
from malguard.forensics.case_store import case_store
from malguard.forensics.similarity import similarity_store
from malguard.forensics.attribution import attribution_store
from malguard.security.access_control import Principal
from malguard.security_intelligence.ioc.models import (
    IOC,
    ValidationStatus,
)
from malguard.security_intelligence.ioc.normalizer import IOCNormalizer
from malguard.security_intelligence.ioc.validator import IOCValidator

logger = get_logger("ioc_index")

#: Indicator types the pivot supports for cross-analysis search.
PIVOT_TYPES = frozenset({"sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url"})

#: Hard cap on observations indexed per analysis so a single analysis cannot
#: balloon the cross-analysis index.
MAX_OBSERVATIONS_PER_ANALYSIS = 500

#: Hard cap on observations returned for one pivot value.
MAX_PIVOT_OBSERVATIONS = 500

#: Hard cap on graph nodes returned.
MAX_GRAPH_NODES = 200
#: Maximum graph traversal depth from the seed.
MAX_GRAPH_DEPTH = 2


def _parse_observed_at(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _evidence_to_ioc(row: dict[str, Any], analysis_id: str) -> IOC | None:
    """Convert one normalized Phase 1 evidence row into an IOC.

    Returns ``None`` when the row is not IOC-shaped (no indicator type/value).
    """
    indicator_type = row.get("indicator_type")
    indicator_value = row.get("indicator_value")
    if not indicator_type or not indicator_value:
        return None
    if indicator_type not in IOC_TYPES:
        return None
    return IOC(
        indicator_type=indicator_type,
        original_value=indicator_value,
        source=str(row.get("engine") or ""),
        source_reference=row.get("source_reference") or row.get("external_reference"),
        confidence=str(row.get("confidence") or "unverified"),
        confidence_basis=row.get("confidence_basis"),
        external_reference=row.get("external_reference"),
        first_observed=row.get("observed_at"),
        related_evidence_ids=row.get("related_evidence_ids") or [],
    )


class IOCObservationStore:
    """CRUD and query operations for the cross-analysis IOC observation index.

    All methods open their own short transaction through
    :func:`malguard.db.session.session_scope`. Reads are ownership-scoped: a
    principal only observes IOCs from analyses they may access.
    """

    # ------------------------------------------------------------- indexing

    def index_analysis(
        self,
        analysis_id: str,
        owner: Principal | None = None,
    ) -> int:
        """Index the IOC observations from one analysis's persistent evidence.

        Idempotent: existing observations for this analysis are replaced, so
        re-indexing never creates duplicates. Returns the number of
        observations indexed.

        Returns ``0`` when the analysis is not visible to ``owner`` or has no
        IOC-shaped evidence.
        """
        # Internal indexing is a system projection; it must not be blocked by
        # caller ownership. The source analysis existence is the only gate.
        owner_user_id = owner.user_id if owner else None
        include_all = True if owner is None else bool(owner.is_admin)
        if not analysis_store.visible_to(
            analysis_id,
            owner_user_id=owner_user_id,
            include_all=include_all,
        ):
            return 0

        page = analysis_store.list_evidence(
            analysis_id,
            owner_user_id=owner_user_id,
            include_all=include_all,
            limit=MAX_OBSERVATIONS_PER_ANALYSIS,
            offset=0,
        )
        rows = list((page or {}).get("items") or [])
        normalizer = IOCNormalizer()
        validator = IOCValidator()

        observations: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for row in rows:
            ioc = _evidence_to_ioc(row, analysis_id)
            if ioc is None:
                continue
            ioc = normalizer.normalize(ioc)
            ioc = validator.validate(ioc)
            if ioc.validation_status != ValidationStatus.VALID:
                continue
            key = (ioc.indicator_type, ioc.normalized_value)
            if key in seen:
                continue
            seen.add(key)
            first = _parse_observed_at(ioc.first_observed)
            observations.append(
                {
                    "analysis_id": analysis_id,
                    "indicator_type": ioc.indicator_type,
                    "normalized_value": ioc.normalized_value,
                    "original_value": ioc.original_value,
                    "evidence_id": ioc.related_evidence_ids and None,  # placeholder, set below
                    "evidence_id_real": row.get("evidence_id"),
                    "source_engine": ioc.source,
                    "confidence": ioc.confidence,
                    "confidence_basis": ioc.confidence_basis,
                    "provenance": ioc.source_reference or ioc.external_reference,
                    "first_observed_at": first,
                    "last_observed_at": first,
                }
            )

        with session_scope() as db:
            # Idempotent replacement: drop this analysis's observations, then
            # re-insert. All inside one transaction.
            db.execute(
                delete(IOCObservation).where(IOCObservation.analysis_id == analysis_id)
            )
            for obs in observations:
                db.add(
                    IOCObservation(
                        analysis_id=obs["analysis_id"],
                        indicator_type=obs["indicator_type"],
                        normalized_value=obs["normalized_value"],
                        original_value=obs["original_value"],
                        evidence_id=obs["evidence_id_real"],
                        source_engine=obs["source_engine"],
                        confidence=obs["confidence"],
                        confidence_basis=obs["confidence_basis"],
                        provenance=obs["provenance"],
                        first_observed_at=obs["first_observed_at"],
                        last_observed_at=obs["last_observed_at"],
                    )
                )
            db.flush()
            return len(observations)

    # ------------------------------------------------------------- retrieval

    def _analysis_ownership_scope(
        self,
        db: Session,
        owner: Principal | None,
        include_all: bool,
    ):
        """WHERE clauses restricting analyses to those ``owner`` may see."""
        if include_all and owner is not None and owner.is_admin:
            return []
        if owner is not None:
            mine = select(User.id).where(User.external_id == owner.user_id)
            return [
                or_(
                    Analysis.owner_id.in_(mine),
                    Analysis.owner_id.is_(None),
                )
            ]
        return [Analysis.owner_id.is_(None)]

    def find_observations(
        self,
        indicator_type: str,
        normalized_value: str,
        owner: Principal | None = None,
        *,
        include_all: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        """All observations for one normalized indicator, ownership-scoped.

        Returns a page dict:
            ``indicator_type``, ``normalized_value``, ``total``, ``offset``,
            ``limit``, ``has_more``, ``observations`` (list of dicts).
        Each observation carries the analysis id, file metadata, first/last
        observed, engine, confidence, provenance, and evidence reference.
        """
        if indicator_type not in PIVOT_TYPES:
            raise ValueError(f"unsupported indicator type: {indicator_type!r}")
        limit = max(1, min(int(limit), MAX_PIVOT_OBSERVATIONS))
        offset = max(0, int(offset))

        with session_scope() as db:
            scope = self._analysis_ownership_scope(db, owner, include_all)
            base = (
                select(IOCObservation)
                .join(
                    Analysis,
                    Analysis.external_id == IOCObservation.analysis_id,
                )
                .where(
                    IOCObservation.indicator_type == indicator_type,
                    IOCObservation.normalized_value == normalized_value,
                    *scope,
                )
            )
            total = int(
                db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
            )
            rows = (
                db.execute(
                    base.order_by(
                        IOCObservation.first_observed_at.desc().nullslast(),
                        IOCObservation.analysis_id,
                    )
                    .offset(offset)
                    .limit(limit)
                )
                .scalars()
                .unique()
                .all()
            )
            observations = [self._observation_dict(db, obs) for obs in rows]
            return {
                "indicator_type": indicator_type,
                "normalized_value": normalized_value,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(observations) < total,
                "observations": observations,
            }

    def _observation_dict(
        self, db: Session, obs: IOCObservation
    ) -> dict[str, Any]:
        # File metadata for the observation's analysis, ownership already
        # enforced by the enclosing query.
        row = (
            db.execute(
                select(Analysis)
                .options(selectinload(Analysis.file_sample))
                .where(Analysis.external_id == obs.analysis_id)
            )
            .scalars()
            .first()
        )
        sample = row.file_sample if row else None
        return {
            "analysis_id": obs.analysis_id,
            "file_name": row.original_file_name if row else None,
            "file_type": row.file_type if row else None,
            "sha256": sample.sha256 if sample else None,
            "indicator_type": obs.indicator_type,
            "normalized_value": obs.normalized_value,
            "original_value": obs.original_value,
            "evidence_id": obs.evidence_id,
            "source_engine": obs.source_engine,
            "confidence": obs.confidence,
            "confidence_basis": obs.confidence_basis,
            "provenance": obs.provenance,
            "first_observed": obs.first_observed_at.isoformat()
            if obs.first_observed_at
            else None,
            "last_observed": obs.last_observed_at.isoformat()
            if obs.last_observed_at
            else None,
        }

    # ------------------------------------------------------------- graph

    def graph(
        self,
        *,
        analysis_id: str | None = None,
        case_id: str | None = None,
        indicator_type: str | None = None,
        value: str | None = None,
        owner: Principal | None = None,
        include_all: bool = False,
        max_nodes: int = MAX_GRAPH_NODES,
        max_depth: int = MAX_GRAPH_DEPTH,
    ) -> dict[str, Any]:
        """Build a bounded evidence-backed relationship graph.

        Exactly one of ``analysis_id``, ``case_id``, or
        ``(indicator_type, value)`` should be supplied; otherwise the result is
        empty. Nodes and edges are limited to ``max_nodes`` and ``max_depth``
        and filtered to records the caller may access.
        """
        max_nodes = max(1, min(int(max_nodes), MAX_GRAPH_NODES))
        max_depth = max(1, min(int(max_depth), MAX_GRAPH_DEPTH))
        owner_user_id = owner.user_id if owner else None

        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str, str]] = set()

        def add_node(node_id: str, node_type: str, label: str, **extra) -> None:
            if node_id in nodes:
                return
            if len(nodes) >= max_nodes:
                return
            nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "label": label,
                **extra,
            }

        def add_edge(source: str, target: str, rel: str, **extra) -> None:
            key = (source, target, rel)
            if key in seen_edges:
                return
            if source not in nodes or target not in nodes:
                return
            seen_edges.add(key)
            edges.append(
                {"source": source, "target": target, "relationship": rel, **extra}
            )

        def analysis_accessible(aid: str) -> bool:
            return bool(
                analysis_store.visible_to(
                    aid,
                    owner_user_id=owner_user_id,
                    include_all=include_all,
                )
            )

        def case_accessible(cid: str) -> bool:
            return case_store.get_case(cid, owner=owner) is not None

        # ------------------------------------------------------------------
        # Seed
        # ------------------------------------------------------------------
        seed_analyses: list[str] = []
        seed_indicator: tuple[str, str] | None = None

        if analysis_id:
            if not analysis_accessible(analysis_id):
                return {"nodes": [], "edges": [], "seed": None, "truncated": False}
            seed_analyses = [analysis_id]
            seed = {"kind": "analysis", "id": analysis_id}
        elif case_id:
            if not case_accessible(case_id):
                return {"nodes": [], "edges": [], "seed": None, "truncated": False}
            with session_scope() as db:
                row = (
                    db.execute(
                        select(InvestigationCase).where(
                            InvestigationCase.case_number == case_id
                        )
                    )
                    .scalars()
                    .first()
                )
            if row is None:
                return {"nodes": [], "edges": [], "seed": None, "truncated": False}
            seed_analyses = [
                link.analysis_id for link in (row.analyses or [])
            ]
            seed = {"kind": "case", "id": case_id}
        elif indicator_type and value:
            if indicator_type not in PIVOT_TYPES:
                return {"nodes": [], "edges": [], "seed": None, "truncated": False}
            seed_indicator = (indicator_type, value)
            seed = {"kind": "indicator", "type": indicator_type, "value": value}
        else:
            return {"nodes": [], "edges": [], "seed": None, "truncated": False}

        truncated = False

        with session_scope() as db:
            # ------------------------------------------------------------------
            # Depth 0: seed analyses + their samples
            # ------------------------------------------------------------------
            depth0_analyses: list[str] = []
            if seed_analyses:
                depth0_analyses = [a for a in seed_analyses if analysis_accessible(a)]
            elif seed_indicator is not None:
                itype, val = seed_indicator
                obs_rows = (
                    db.execute(
                        select(IOCObservation)
                        .where(
                            IOCObservation.indicator_type == itype,
                            IOCObservation.normalized_value == val,
                        )
                        .limit(max_nodes)
                    )
                    .scalars()
                    .unique()
                    .all()
                )
                depth0_analyses = [
                    o.analysis_id
                    for o in obs_rows
                    if analysis_accessible(o.analysis_id)
                ]

            for aid in depth0_analyses:
                if len(nodes) >= max_nodes:
                    truncated = True
                    break
                row = (
                    db.execute(
                        select(Analysis)
                        .options(selectinload(Analysis.file_sample))
                        .where(Analysis.external_id == aid)
                    )
                    .scalars()
                    .first()
                )
                if row is None:
                    continue
                add_node(aid, "analysis", row.original_file_name or aid)
                sample = row.file_sample
                if sample is not None:
                    add_node(
                        sample.sha256,
                        "file_sample",
                        sample.file_name or sample.sha256[:16],
                        sha256=sample.sha256,
                        file_type=sample.detected_type,
                    )
                    add_edge(aid, sample.sha256, "analyzed_sample")

            # ------------------------------------------------------------------
            # Depth 1: IOCs for the seed analyses, then analyses sharing them
            # ------------------------------------------------------------------
            indicator_nodes: dict[tuple[str, str], str] = {}
            analysis_obs: dict[str, list[IOCObservation]] = {}

            if seed_indicator is not None:
                itype, val = seed_indicator
                obs_rows = (
                    db.execute(
                        select(IOCObservation)
                        .where(
                            IOCObservation.indicator_type == itype,
                            IOCObservation.normalized_value == val,
                        )
                    )
                    .scalars()
                    .unique()
                    .all()
                )
                for o in obs_rows:
                    if not analysis_accessible(o.analysis_id):
                        continue
                    analysis_obs.setdefault(o.analysis_id, []).append(o)

            if depth0_analyses and not seed_indicator:
                obs_rows = (
                    db.execute(
                        select(IOCObservation).where(
                            IOCObservation.analysis_id.in_(depth0_analyses)
                        )
                    )
                    .scalars()
                    .unique()
                    .all()
                )
                for o in obs_rows:
                    analysis_obs.setdefault(o.analysis_id, []).append(o)

            for aid, obs_list in analysis_obs.items():
                if aid not in nodes:
                    continue
                for o in obs_list:
                    key = (o.indicator_type, o.normalized_value)
                    if key not in indicator_nodes:
                        if len(nodes) >= max_nodes:
                            truncated = True
                            break
                        label = o.original_value or o.normalized_value
                        add_node(
                            f"ioc:{o.indicator_type}:{o.normalized_value}",
                            o.indicator_type,
                            label,
                            normalized_value=o.normalized_value,
                            original_value=o.original_value,
                        )
                        indicator_nodes[key] = f"ioc:{o.indicator_type}:{o.normalized_value}"
                    if len(nodes) >= max_nodes:
                        truncated = True
                        break
                    inode = indicator_nodes[key]
                    add_edge(aid, inode, "contains_ioc", evidence_id=o.evidence_id)
                    add_edge(
                        inode,
                        aid,
                        "observed_in",
                        evidence_id=o.evidence_id,
                        first_observed=o.first_observed_at.isoformat()
                        if o.first_observed_at
                        else None,
                    )

                # Depth 2: other analyses sharing each indicator (bounded).
                if max_depth < 2:
                    continue
                for o in obs_list:
                    key = (o.indicator_type, o.normalized_value)
                    shared = (
                        db.execute(
                            select(IOCObservation.analysis_id)
                            .where(
                                IOCObservation.indicator_type == key[0],
                                IOCObservation.normalized_value == key[1],
                            )
                        )
                        .scalars()
                        .all()
                    )
                    for other in shared:
                        if other == aid or not analysis_accessible(other):
                            continue
                        if other not in nodes:
                            if len(nodes) >= max_nodes:
                                truncated = True
                                break
                            orow = (
                                db.execute(
                                    select(Analysis)
                                    .options(selectinload(Analysis.file_sample))
                                    .where(Analysis.external_id == other)
                                )
                                .scalars()
                                .first()
                            )
                            if orow is None:
                                continue
                            add_node(other, "analysis", orow.original_file_name or other)
                            osample = orow.file_sample
                            if osample is not None:
                                add_node(
                                    osample.sha256,
                                    "file_sample",
                                    osample.file_name or osample.sha256[:16],
                                    sha256=osample.sha256,
                                    file_type=osample.detected_type,
                                )
                                add_edge(other, osample.sha256, "analyzed_sample")
                        if other in nodes:
                            add_edge(other, f"ioc:{key[0]}:{key[1]}", "contains_ioc")
                            add_edge(
                                f"ioc:{key[0]}:{key[1]}",
                                other,
                                "observed_in",
                            )
                    if truncated:
                        break
                if truncated:
                    break

            # ------------------------------------------------------------------
            # Case links for included analyses
            # ------------------------------------------------------------------
            for aid in list(nodes):
                if nodes[aid]["type"] != "analysis":
                    continue
                if len(nodes) >= max_nodes:
                    truncated = True
                    break
                links = (
                    db.execute(
                        select(CaseAnalysisLink.case_id)
                        .where(CaseAnalysisLink.analysis_id == aid)
                    )
                    .scalars()
                    .all()
                )
                for link_case_id in links:
                    # link_case_id is the InvestigationCase surrogate id; need case_number.
                    crow = (
                        db.execute(
                            select(InvestigationCase).where(
                                InvestigationCase.id == link_case_id
                            )
                        )
                        .scalars()
                        .first()
                    )
                    if crow is None or not case_accessible(crow.case_number):
                        continue
                    add_node(
                        crow.case_number,
                        "investigation_case",
                        crow.title or crow.case_number,
                        status=crow.status,
                    )
                    add_edge(aid, crow.case_number, "linked_to_case")
                    add_edge(crow.case_number, aid, "contains_analysis")
                if truncated:
                    break

            # ------------------------------------------------------------------
            # Attribution links for seed analyses (evidence-backed, conservative)
            # ------------------------------------------------------------------
            for aid in list(nodes):
                if nodes[aid]["type"] != "analysis":
                    continue
                if len(nodes) >= max_nodes:
                    truncated = True
                    break
                try:
                    attr = attribution_store.get_current(aid)
                except Exception:
                    attr = {}
                for kind in ("family", "campaign"):
                    rec = (attr or {}).get(kind) or {}
                    name = rec.get("name")
                    status = rec.get("status")
                    if not name or name == "Unknown" or status in {None, "unknown", "Unknown"}:
                        continue
                    nid = f"{kind}:{str(name).strip().lower()}"
                    add_node(
                        nid,
                        "malware_family" if kind == "family" else "campaign",
                        str(name),
                        attribution_status=status,
                        confidence_level=rec.get("confidence_level"),
                        method=rec.get("method"),
                    )
                    rel = "possibly_belongs_to_family" if kind == "family" else "possibly_associated_with_campaign"
                    add_edge(aid, nid, rel, attribution_status=status, evidence_id=(rec.get("supporting_evidence") or [{}])[0].get("evidence_id"))
                if truncated:
                    break

            # ------------------------------------------------------------------
            # Similarity links for seed analyses
            # ------------------------------------------------------------------
            for aid in list(nodes):
                if nodes[aid]["type"] != "analysis":
                    continue
                if len(nodes) >= max_nodes:
                    truncated = True
                    break
                arow = (
                    db.execute(
                        select(Analysis)
                        .options(selectinload(Analysis.file_sample))
                        .where(Analysis.external_id == aid)
                    )
                    .scalars()
                    .first()
                )
                if arow is None or arow.file_sample is None:
                    continue
                sim_result = similarity_store.find_similar(
                    sample_sha256=arow.file_sample.sha256,
                    owner_user_id=owner_user_id,
                    include_all=include_all,
                    limit=10,
                    offset=0,
                )
                for match in sim_result.get("matches", []):
                    if match["analysis_id"] == aid:
                        continue
                    if len(nodes) >= max_nodes:
                        truncated = True
                        break
                    sim_match_node = f"analysis:{match['analysis_id']}"
                    if sim_match_node not in nodes:
                        srow = (
                            db.execute(
                                select(Analysis)
                                .options(selectinload(Analysis.file_sample))
                                .where(Analysis.external_id == match["analysis_id"])
                            )
                            .scalars()
                            .first()
                        )
                        if srow is None:
                            continue
                        add_node(
                            sim_match_node,
                            "analysis",
                            srow.original_file_name or match["analysis_id"],
                        )
                        ssample = srow.file_sample
                        if ssample is not None:
                            add_node(
                                ssample.sha256,
                                "file_sample",
                                ssample.file_name or ssample.sha256[:16],
                                sha256=ssample.sha256,
                                file_type=ssample.detected_type,
                            )
                            add_edge(sim_match_node, ssample.sha256, "analyzed_sample")
                    add_edge(aid, sim_match_node, "similar_to", similarity=match["similarity"])
                    add_edge(sim_match_node, aid, "similar_to", similarity=match["similarity"])
                if truncated:
                    break

            # Final pass: attach attribution nodes for any analysis nodes present.
            for aid in list(nodes):
                if nodes[aid]["type"] != "analysis" or len(nodes) >= max_nodes:
                    if len(nodes) >= max_nodes:
                        truncated = True
                    continue
                try:
                    attr = attribution_store.get_current(aid)
                except Exception:
                    continue
                for kind in ("family", "campaign"):
                    rec = (attr or {}).get(kind) or {}
                    name = rec.get("name")
                    status = rec.get("status")
                    if not name or name == "Unknown" or status in {None, "unknown", "Unknown"}:
                        continue
                    nid = f"{kind}:{str(name).strip().lower()}"
                    add_node(
                        nid,
                        "malware_family" if kind == "family" else "campaign",
                        str(name),
                        attribution_status=status,
                        confidence_level=rec.get("confidence_level"),
                        confidence_score=rec.get("confidence_score"),
                        method=rec.get("method"),
                        method_version=rec.get("method_version"),
                    )
                    rel = "possibly_belongs_to_family" if kind == "family" else "possibly_associated_with_campaign"
                    ev = (rec.get("supporting_evidence") or [{}])[0]
                    add_edge(aid, nid, rel, attribution_status=status, evidence_id=ev.get("evidence_id"), confidence_level=rec.get("confidence_level"))
                    # Evidence-backed context edges; only from attributed/candidate records.
                    if kind == "campaign":
                        for ioc in (rec.get("related_iocs") or [])[:10]:
                            itype = ioc.get("indicator_type"); ival = ioc.get("indicator_value")
                            if not itype or not ival:
                                continue
                            inode = f"ioc:{itype}:{ival}"
                            add_node(inode, str(itype), str(ival), normalized_value=str(ival))
                            add_edge(nid, inode, "shares_ioc", attribution_status=status, evidence_id=ioc.get("evidence_id"))
                    for tech in (rec.get("related_techniques") or [])[:10]:
                        tnode = f"attck:{tech}"
                        add_node(tnode, "attack_technique", str(tech))
                        add_edge(nid, tnode, "associated_with_attack_technique", attribution_status=status)

        return {
            "nodes": list(nodes.values()),
            "edges": edges,
            "seed": seed,
            "truncated": truncated,
            "node_count": len(nodes),
            "edge_count": len(edges),
        }


ioc_index = IOCObservationStore()
