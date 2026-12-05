"""Reproducible, harmless graduation-demo evidence generator.

Runs the five graduation-defense scenarios and writes their real output to
``results/``. Nothing here executes a malware sample or contacts a live MISP
server; scenario D is explicitly labelled as a mock.

Usage (from the repository root, with the project virtualenv):
    .venv\\Scripts\\python.exe experiments\\security_intelligence\\graduation_demo\\run_demo.py
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEMO_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT))

# Isolate every writable path before importing application modules.
_RUNTIME = Path(tempfile.mkdtemp(prefix="malguard_graduation_demo_"))
os.environ["MALGUARD_DATA_DIR"] = str(_RUNTIME / "data")
os.environ["MALGUARD_UPLOAD_DIR"] = str(_RUNTIME / "uploads")
os.environ["MALGUARD_REPORT_DIR"] = str(_RUNTIME / "reports")
os.environ["MALGUARD_DATABASE_URL"] = f"sqlite:///{(_RUNTIME / 'data' / 'malguard.db').as_posix()}"

RESULTS = DEMO_DIR / "results"
FIXTURES = DEMO_DIR / "fixtures"
RESULTS.mkdir(parents=True, exist_ok=True)
FIXTURES.mkdir(parents=True, exist_ok=True)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_path(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def write_json(name: str, payload: dict) -> Path:
    path = RESULTS / name
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def risk_summary(assessment) -> dict:
    return {
        "verdict": assessment.verdict,
        "severity": assessment.severity,
        "confidence": assessment.confidence,
        "evidence_coverage": assessment.evidence_coverage,
        "baseline_score": assessment.baseline_score,
        "evidence_score": assessment.evidence_score,
        "combined_score": assessment.combined_score,
        "score_basis": assessment.score_basis,
        "scoring_evidence_ids": assessment.scoring_evidence_ids,
        "corroboration_ids": assessment.corroboration_ids,
        "evidence_breakdown": assessment.evidence_breakdown,
        "limitations": assessment.limitations,
    }


def verdict_dict(verdict) -> dict:
    return {
        "engine": verdict.engine,
        "status": verdict.status,
        "evidence_count": verdict.evidence_count,
        "error": verdict.error,
        "runtime_ms": verdict.runtime_ms,
    }


# ---------------------------------------------------------------------------
# Scenario A: YARA + IOC on harmless text
# ---------------------------------------------------------------------------
def scenario_a():
    from malguard.risk.engine import RiskEngine
    from malguard.security_intelligence.ioc import ExtractionSource, IOCExtractor
    from malguard.security_intelligence.pipeline import SecurityIntelligenceService
    from malguard.security_intelligence.yara import YaraScanner
    from malguard.security_intelligence.yara.rules import build_demo_rule_manager

    text = (
        b"powershell -enc AAAA FromBase64String($x); IEX($x)\n"
        b"beacon malguard-test.invalid 192.0.2.10\n"
    )
    fixture = FIXTURES / "scenario_a_harmless.txt"
    fixture.write_bytes(text)
    digest = sha256_bytes(text)

    service = SecurityIntelligenceService()
    result = service.analyze(
        analysis_id=f"demo-a-{uuid.uuid4().hex[:10]}",
        file_sha256=digest,
        file_type="txt",
        storage_path=str(fixture),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
    )

    demo_scanner = YaraScanner(rule_manager=build_demo_rule_manager())
    demo_scan = demo_scanner.scan(str(fixture), analysis_id="demo-a-marker")
    iocs = IOCExtractor().extract_from_bytes(
        text, ExtractionSource(analyzer="graduation_demo", file_path=str(fixture))
    )

    payload = {
        "scenario": "A",
        "label": "YARA + IOC extraction",
        "mock": False,
        "generated_at": now(),
        "fixture": {
            "path": str(fixture.relative_to(REPO_ROOT)),
            "sha256": digest,
            "size": len(text),
        },
        "analysis_id": result.analysis_id,
        "engine_verdicts": {
            name: verdict_dict(v) for name, v in result.engine_verdicts.items()
        },
        "production_yara_matches": [
            m.to_dict() for m in result.evidence_store.all() if m.engine == "yara"
        ],
        "demo_marker_scan": demo_scan["result"],
        "iocs": [ioc.to_dict() for ioc in iocs],
        "extended_risk": risk_summary(result.extended_risk),
        "si_result": result.to_dict(),
    }
    write_json("scenario_a_yara_ioc.json", payload)
    return payload, result


# ---------------------------------------------------------------------------
# Scenario B: real capa on a harmless Windows PE
# ---------------------------------------------------------------------------
def scenario_b():
    from malguard.risk.engine import RiskEngine
    from malguard.security_intelligence.pipeline import SecurityIntelligenceService

    target = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "where.exe"
    assert target.is_file(), f"harmless PE fixture not found: {target}"
    digest = sha256_path(target)

    service = SecurityIntelligenceService()
    capa_result = service.capa_runner.run(str(target), "pe", digest)
    result = service.analyze(
        analysis_id=f"demo-b-{uuid.uuid4().hex[:10]}",
        file_sha256=digest,
        file_type="pe",
        storage_path=str(target),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
    )

    payload = {
        "scenario": "B",
        "label": "Real Mandiant capa on a harmless Windows PE",
        "mock": False,
        "generated_at": now(),
        "fixture": {
            "path": str(target),
            "sha256": digest,
            "size": target.stat().st_size,
            "note": "Microsoft-signed Windows command; not malware and never executed by MalGuard.",
        },
        "analysis_id": result.analysis_id,
        "capa": {
            "status": capa_result.status.value,
            "capa_version": capa_result.capa_version,
            "ruleset_version": capa_result.ruleset_version,
            "file_format": capa_result.file_format,
            "match_count": len(capa_result.matches),
            "matches": [m.to_dict() for m in capa_result.matches],
        },
        "engine_verdicts": {
            name: verdict_dict(v) for name, v in result.engine_verdicts.items()
        },
        "extended_risk": risk_summary(result.extended_risk),
        "si_result": result.to_dict(),
    }
    write_json("scenario_b_capa.json", payload)
    return payload, result


# ---------------------------------------------------------------------------
# Scenario C: ATT&CK mapping + STIX 2.1 export
# ---------------------------------------------------------------------------
def scenario_c(capa_payload: dict):
    from malguard.security_intelligence.pipeline import SecurityIntelligenceService
    from malguard.security_intelligence.stix import STIXBuilder, STIXValidator

    technique_ids = sorted(
        {
            ref
            for match in capa_payload["capa"]["matches"]
            for ref in match.get("attck_references", [])
        }
    )
    service = SecurityIntelligenceService()
    dataset = service._load_attack_dataset()
    assert dataset is not None, "pinned ATT&CK dataset could not be loaded"
    techniques = [
        {
            "technique_id": tid,
            "name": dataset.techniques[tid].name,
            "tactic": dataset.techniques[tid].tactic,
        }
        for tid in technique_ids
        if tid in dataset.techniques
    ]

    builder = STIXBuilder(organization_name="MalGuard")
    builder.add_identity()
    file_ref = builder.add_file(
        capa_payload["fixture"]["sha256"],
        file_name=Path(capa_payload["fixture"]["path"]).name,
        file_size=capa_payload["fixture"]["size"],
    )
    for tech in techniques:
        builder.add_attack_pattern(tech["name"], tech["technique_id"])
    builder.add_observed_data([file_ref])
    builder.add_report("MalGuard graduation demo: capa and ATT&CK")
    bundle = builder.build()

    import stix2

    stix2.parse(json.dumps(bundle), allow_custom=False)
    validation = STIXValidator().validate_bundle(bundle)

    payload = {
        "scenario": "C",
        "label": "ATT&CK mapping and STIX 2.1 export",
        "mock": False,
        "generated_at": now(),
        "source_scenario": "B",
        "attack_dataset": {
            "version": dataset.version,
            "digest": dataset.digest,
            "technique_count": len(dataset.techniques),
            "tactic_count": len(dataset.tactics),
        },
        "mapped_techniques": techniques,
        "stix_bundle": bundle,
        "stix_validation": {
            "valid": validation.valid,
            "errors": validation.errors,
            "warnings": validation.warnings,
            "object_count": len(bundle["objects"]),
        },
    }
    write_json("scenario_c_attack_stix.json", payload)
    return payload


# ---------------------------------------------------------------------------
# Scenario D: MISP, mock and live-unconfigured
# ---------------------------------------------------------------------------
def scenario_d(b_result):
    from malguard.security_intelligence.threat_intelligence.misp import (
        MISPAttribute,
        MISPConfig,
        MISPResult,
        MISPService,
        MISPStatus,
    )

    class FakeMISPClient:
        def is_available(self):
            return True

        def search_attribute(self, value, attribute_type):
            return MISPResult(
                status=MISPStatus.ENABLED,
                indicator=value,
                indicator_type=attribute_type,
                matches=[
                    MISPAttribute(
                        attribute_uuid="mock-attribute-0001",
                        attribute_type=attribute_type,
                        value=value,
                        category="Payload delivery",
                        event_uuid="mock-event-0001",
                        event_info="MOCKED EVENT - not fetched from a MISP server",
                        threat_level_id=2,
                        threat_level_name="high",
                        source_organization="MockOrg",
                    )
                ],
            )

        def check_warning_list(self, value):
            return []

    class FakeMISPService:
        def __init__(self):
            self.config = MISPConfig(
                url="https://misp.invalid", api_key="mock", enabled=True
            )
            self.client = FakeMISPClient()

        def is_available(self):
            return True

        def lookup_indicator(self, value, indicator_type, use_cache=True):
            return self.client.search_attribute(value, indicator_type)

    live = MISPService().lookup_indicator("malguard-test.invalid", "domain")

    # Re-run the same harmless PE through a service with a mocked MISP client.
    from malguard.risk.engine import RiskEngine
    from malguard.security_intelligence.pipeline import SecurityIntelligenceService

    service = SecurityIntelligenceService()
    service.misp_service = FakeMISPService()
    where = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "where.exe"
    result = service.analyze(
        analysis_id=f"demo-d-{uuid.uuid4().hex[:10]}",
        file_sha256=sha256_path(where),
        file_type="pe",
        storage_path=str(where),
        features={},
        ml_result=None,
        baseline_risk_result=RiskEngine().compute({}, None),
    )
    mocked = result

    ti_evidence = [
        e.to_dict() for e in mocked.evidence_store.all() if e.engine == "misp"
    ]
    payload = {
        "scenario": "D",
        "label": "MISP threat-intelligence lookup",
        "generated_at": now(),
        "live_misp": {
            "mock": False,
            "status": live.status.value,
            "error": live.error,
            "has_match": live.has_match,
            "note": "No live MISP server is configured; unavailability is reported, never treated as clean.",
        },
        "mocked_misp": {
            "mock": True,
            "note": "The client is a test double. These are NOT real MISP events.",
            "analysis_id": mocked.analysis_id,
            "engine_verdict": verdict_dict(mocked.engine_verdicts["misp"]),
            "evidence": ti_evidence,
        },
        "extended_risk": risk_summary(mocked.extended_risk),
    }
    write_json("scenario_d_misp.json", payload)
    return payload


# ---------------------------------------------------------------------------
# Scenario E: forensic evidence survives restart and detects tampering
# ---------------------------------------------------------------------------
def scenario_e():
    from malguard.forensics.case_manager import CaseManager, ForensicEvidenceStore
    from malguard.security_intelligence.provenance import ChainOfCustodyLedger

    root = RESULTS / "scenario_e"
    if root.exists():
        shutil.rmtree(root)
    (root / "cases").mkdir(parents=True)
    (root / "evidence").mkdir(parents=True)

    artifact = FIXTURES / "scenario_e_harmless_artifact.txt"
    artifact.write_bytes(
        b"MalGuard graduation demo artifact\nreserved test address: 192.0.2.10\n"
    )
    digest = sha256_path(artifact)

    cases = CaseManager(cases_dir=str(root / "cases"))
    case = cases.create_case(
        title="Graduation demo case",
        description="Harmless forensic persistence check",
        priority="low",
    )
    store = ForensicEvidenceStore(store_dir=str(root / "evidence"))
    record = store.store_evidence(
        evidence_id=f"demo-e-{uuid.uuid4().hex[:8]}",
        source_path=artifact,
        acquisition_method="graduation_demo",
    )
    cases.add_evidence_to_case(case.case_id, record.evidence_id)

    ledger = ChainOfCustodyLedger(case_id=case.case_id)
    ledger.add_event(
        evidence_id=record.evidence_id,
        actor="graduation_demo",
        action="file_received",
        input_reference=str(artifact),
        output_reference=record.storage_object_id,
    )
    ledger.add_event(
        evidence_id=record.evidence_id,
        actor="graduation_demo",
        action="analysis_completed",
        output_reference="scenario_b_capa.json",
    )
    chain_before = ledger.verify_chain()

    # Re-instantiate both managers: this is the restart.
    cases_after = CaseManager(cases_dir=str(root / "cases"))
    store_after = ForensicEvidenceStore(store_dir=str(root / "evidence"))
    loaded_case = cases_after.get_case(case.case_id)
    loaded_record = store_after.get_record(record.evidence_id)
    verify_after_restart = store_after.verify_integrity(record.evidence_id)

    # Tamper with the stored copy, not the source, then restore it.
    stored = Path(record.storage_path)
    original = stored.read_bytes()
    stored.write_bytes(original + b"tampered")
    tamper_check = store_after.verify_integrity(record.evidence_id)
    stored.write_bytes(original)
    restore_check = store_after.verify_integrity(record.evidence_id)

    # The ledger is in-memory only; prove that its hash chain detects tampering.
    ledger.events[0].action = "tampered_action"
    chain_tampered = ledger.verify_chain()

    payload = {
        "scenario": "E",
        "label": "Forensic persistence and tamper detection",
        "mock": False,
        "generated_at": now(),
        "case": {
            "case_id": case.case_id,
            "loaded_after_restart": loaded_case is not None,
            "related_evidence_ids": loaded_case.related_evidence_ids
            if loaded_case
            else [],
        },
        "evidence": {
            "evidence_id": record.evidence_id,
            "source_sha256": digest,
            "stored_sha256": record.file_sha256,
            "storage_object_id": record.storage_object_id,
            "loaded_after_restart": loaded_record is not None,
            "verify_after_restart": verify_after_restart,
            "tamper_check": tamper_check,
            "restore_check": restore_check,
        },
        "chain_of_custody": {
            "persisted": False,
            "note": "The ledger is in-memory only. The hash chain is tamper-evident, not a durable audit log.",
            "verify_before_tamper": chain_before,
            "verify_after_tamper": chain_tampered,
        },
    }
    write_json("scenario_e_forensics.json", payload)
    return payload


# ---------------------------------------------------------------------------
# API capture: real HTTP surface via TestClient
# ---------------------------------------------------------------------------
def capture_api(a_payload: dict, b_payload: dict, c_payload: dict):
    from config.settings import settings
    from malguard.db.bootstrap import create_schema_if_absent
    from malguard.db.session import use_database
    from malguard.security.user_store import user_store

    data_dir = _RUNTIME / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    database_url = f"sqlite:///{(data_dir / 'malguard.db').as_posix()}"
    settings.database_url = database_url
    use_database(database_url)
    create_schema_if_absent()
    user_store.path = data_dir / "users.json"
    user_store.create("demo-admin", "demo-only-passphrase-not-a-real-secret", "admin")
    for name in (
        "rate_limit_per_minute",
        "login_rate_limit_per_minute",
        "upload_rate_limit_per_minute",
        "analysis_rate_limit_per_minute",
        "report_rate_limit_per_minute",
        "admin_rate_limit_per_minute",
    ):
        setattr(settings, name, 100_000)

    from fastapi.testclient import TestClient

    from malguard.api.analysis_store import analysis_store
    from malguard.api.server import app
    from malguard.common.constants import RiskLevel
    from malguard.common.types import AnalysisResult, RiskResult

    base = "/api/v1/security-intelligence"
    captured: dict = {"generated_at": now(), "mock": False, "responses": {}}

    with TestClient(app) as client:
        token = client.get("/api/v1/auth/csrf").json()["csrf_token"]
        login = client.post(
            "/api/v1/auth/login",
            json={
                "username": "demo-admin",
                "password": "demo-only-passphrase-not-a-real-secret",
            },
            headers={"X-CSRF-Token": token},
        )
        assert login.status_code == 200, login.text
        token = client.cookies.get(settings.csrf_cookie_name)

        def post(path, **kwargs):
            kwargs.setdefault("headers", {})["X-CSRF-Token"] = token
            return client.post(path, **kwargs)

        fixture = (FIXTURES / "scenario_a_harmless.txt").read_bytes()
        yara = post(
            f"{base}/yara/scan",
            files={"file": ("scenario_a_harmless.txt", io.BytesIO(fixture), "text/plain")},
        )
        captured["responses"]["yara_scan"] = {
            "status_code": yara.status_code,
            "body": yara.json(),
        }

        ioc = post(
            f"{base}/ioc/extract",
            files={"file": ("scenario_a_harmless.txt", io.BytesIO(fixture), "text/plain")},
        )
        captured["responses"]["ioc_extract"] = {
            "status_code": ioc.status_code,
            "body": ioc.json(),
        }

        attck = client.get(f"{base}/attck/techniques")
        attck_body = attck.json()
        captured["responses"]["attck_techniques"] = {
            "status_code": attck.status_code,
            "available": attck_body["available"],
            "dataset_version": attck_body["dataset_version"],
            "dataset_digest": attck_body["dataset_digest"],
            "technique_count": attck_body["technique_count"],
            "tactic_count": attck_body["tactic_count"],
            "mapped": [
                t
                for t in attck_body["techniques"]
                if t["technique_id"] in {m["technique_id"] for m in c_payload["mapped_techniques"]}
            ],
        }

        misp = client.get(
            f"{base}/threat-intel/lookup",
            params={"indicator": "malguard-test.invalid", "indicator_type": "domain"},
        )
        captured["responses"]["misp_live_lookup"] = {
            "status_code": misp.status_code,
            "body": misp.json(),
        }

        def register_analysis(name: str, payload: dict, sha: str, size: int) -> str:
            analysis_id = f"demo-api-{name}-{uuid.uuid4().hex[:8]}"
            analysis_store.create(
                analysis_id,
                file_name=f"{name}.txt",
                file_type="txt",
                sha256=sha,
                file_size=size,
            )
            result = AnalysisResult(
                file_name=f"{name}.txt",
                file_type="txt",
                sha256=sha,
                file_size=size,
                is_malicious=False,
                ml_result=None,
                risk_result=RiskResult(
                    score=0.0, level=RiskLevel.INCONCLUSIVE.value, breakdown=[]
                ),
                explanation="",
                features={},
                started_at=datetime.now(timezone.utc),
                completed_at=datetime.now(timezone.utc),
                status="completed",
            )
            result.analysis_evidence = {"security_intelligence": payload}
            analysis_store.save(analysis_id, result)
            return analysis_id

        stix_exports = {}
        for name, payload in (("a", a_payload), ("b", b_payload)):
            analysis_id = register_analysis(
                name,
                payload["si_result"],
                payload["fixture"]["sha256"],
                1,
            )
            response = post(
                f"{base}/stix/export",
                json={"analysis_id": analysis_id, "case_id": "graduation-demo"},
            )
            stix_exports[name] = {
                "analysis_id": analysis_id,
                "status_code": response.status_code,
                "body": response.json(),
            }
        captured["responses"]["stix_export"] = stix_exports

        pdf = client.get(f"/api/v1/reports/{stix_exports['a']['analysis_id']}/download")
        pdf_bytes = pdf.content
        captured["responses"]["pdf_report"] = {
            "status_code": pdf.status_code,
            "content_type": pdf.headers.get("content-type"),
            "content_length": len(pdf_bytes),
            "pdf_magic": pdf_bytes[:5] == b"%PDF-",
            "content_disposition": pdf.headers.get("content-disposition"),
            "leaks_repo_path": b"D:\\MalGuard" in pdf_bytes,
            "leaks_user_path": b"C:\\Users" in pdf_bytes,
        }

        explain = client.get(f"{base}/explain/{stix_exports['b']['analysis_id']}")
        explain_body = explain.json()
        captured["responses"]["explain"] = {
            "status_code": explain.status_code,
            "model_available": explain_body["model_explanation"]["available"],
            "model_reason": explain_body["model_explanation"]["reason"],
            "security_finding_count": len(
                explain_body["security_explanation"]["findings"]
            ),
            "engines": sorted(
                {
                    finding["engine"]
                    for finding in explain_body["security_explanation"]["findings"]
                }
            ),
            "risk_verdict": explain_body["risk_assessment"]["verdict"],
        }

        dashboard = client.get(f"/dashboard/analysis/{stix_exports['a']['analysis_id']}")
        captured["responses"]["dashboard_analysis"] = {
            "status_code": dashboard.status_code,
            "contains_security_intelligence_panel": "Security Intelligence" in dashboard.text,
            "contains_yara_rule": "MALGUARD_SCRIPT_001" in dashboard.text,
            "contains_ioc": "malguard-test.invalid" in dashboard.text,
        }

    write_json("api_responses.json", captured)
    return captured


def main() -> None:
    manifest = {
        "generated_at": now(),
        "repository_head": "8d39877",
        "python": sys.version,
        "note": "Harmless fixtures only. No malware was executed and no external upload was performed.",
    }
    a_payload, _a_result = scenario_a()
    b_payload, b_result = scenario_b()
    c_payload = scenario_c(b_payload)
    d_payload = scenario_d(b_result)
    e_payload = scenario_e()
    api = capture_api(a_payload, b_payload, c_payload)

    manifest["artifacts"] = sorted(
        p.name for p in RESULTS.iterdir() if p.is_file()
    )
    manifest["scenario_highlights"] = {
        "a_analysis_id": a_payload["analysis_id"],
        "b_analysis_id": b_payload["analysis_id"],
        "b_capa_matches": b_payload["capa"]["match_count"],
        "c_techniques": [t["technique_id"] for t in c_payload["mapped_techniques"]],
        "d_live_status": d_payload["live_misp"]["status"],
        "d_mock_matches": len(d_payload["mocked_misp"]["evidence"]),
        "e_restart_verified": e_payload["evidence"]["verify_after_restart"]["verified"],
        "e_tamper_detected": not e_payload["evidence"]["tamper_check"]["verified"],
        "e_restore_verified": e_payload["evidence"]["restore_check"]["verified"],
        "api_yara_matches": [
            m["rule_id"]
            for m in api["responses"]["yara_scan"]["body"]["result"]["matches"]
        ],
    }
    write_json("manifest.json", manifest)
    print(json.dumps(manifest["scenario_highlights"], indent=2))
    print(f"\nEvidence written to {RESULTS}")


if __name__ == "__main__":
    main()
