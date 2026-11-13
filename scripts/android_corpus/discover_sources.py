#!/usr/bin/env python3
"""Android malware APK source discovery and access documentation.

Researches and documents legitimate sources for Android malware APK binaries,
including access requirements, API mechanisms, and current availability status.

This script does NOT download any samples or bypass any access restrictions.
It only documents what is available and what is needed.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

CORPUS_DIR = Path("E:/MalGuard_External/android/validation_corpus_v1")
METADATA_DIR = CORPUS_DIR / "metadata"


@dataclass
class SourceRecord:
    """Documented access information for one malware/benign APK source."""

    name: str
    official_url: str
    api_documentation_url: str | None
    provides_apk_binaries: bool
    provides_malware_labels: bool
    label_provenance: str
    download_mechanism: str
    access_requirements: str
    api_key_required: bool
    credential_available: bool
    credential_env_var: str | None
    credential_source: str | None
    can_download_without_credential: bool
    restrictions: list[str]
    usage_conditions: str
    suitable_for_malware: bool
    suitable_for_benign: bool
    notes: str


SOURCES: list[SourceRecord] = [
    SourceRecord(
        name="AndroZoo",
        official_url="https://androzoo.uni.lu/",
        api_documentation_url="https://androzoo.uni.lu/api_doc",
        provides_apk_binaries=True,
        provides_malware_labels=True,
        label_provenance="VirusTotal detection count per APK (vt_detection field)",
        download_mechanism="HTTPS GET to https://androzoo.uni.lu/api/download with apikey and sha256 params",
        access_requirements=(
            "Personal API key obtained by emailing androzoo@uni.lu from a "
            "university/research institution email account. Application template "
            "requires name, institution, and institutional email address. "
            "Personal email accounts (gmail, qq, etc.) are not processed."
        ),
        api_key_required=True,
        credential_available=False,
        credential_env_var="ANDROZOO_API_KEY",
        credential_source=None,
        can_download_without_credential=False,
        restrictions=[
            "API key expires after 6 months",
            "Maximum 500,000 successful APK downloads per 6-month period",
            "No redistribution without explicit consent",
            "No commercial use",
            "No application marketplace creation",
        ],
        usage_conditions=(
            "Evaluate legal implications based on local laws and host institution "
            "policies. Acknowledge origin in publications."
        ),
        suitable_for_malware=True,
        suitable_for_benign=False,
        notes=(
            "CSV listing of all APKs (with SHA256, VT detection counts, package "
            "names, markets) is publicly downloadable without credentials, but "
            "actual APK binary downloads require an API key."
        ),
    ),
    SourceRecord(
        name="MalwareBazaar (abuse.ch)",
        official_url="https://bazaar.abuse.ch/",
        api_documentation_url="https://bazaar.abuse.ch/api/",
        provides_apk_binaries=True,
        provides_malware_labels=True,
        label_provenance="MalwareBazaar signature/family field + ClamAV detections",
        download_mechanism="HTTP POST to https://mb-api.abuse.ch/api/v1/ with Auth-Key header",
        access_requirements=(
            "Free Auth-Key obtained from https://auth.abuse.ch/. Must include "
            "Auth-Key HTTP header on every request."
        ),
        api_key_required=True,
        credential_available=False,
        credential_env_var="MALWAREBAZAAR_AUTH_KEY",
        credential_source=None,
        can_download_without_credential=False,
        restrictions=[
            "Daily download limit applies (documented in FAQ)",
            "Samples are zipped and password-protected with password 'infected'",
            "Confirmed malware only for submissions",
            "Adware/PUPs are not considered malware",
        ],
        usage_conditions=(
            "Free for community use under abuse.ch Fair Use Principles. "
            "Commercial use may require enhanced API subscription. "
            "Do not submit adware/PUPs as malware."
        ),
        suitable_for_malware=True,
        suitable_for_benign=False,
        notes=(
            "Query methods include: get_file (download), get_info (hash lookup), "
            "recent_detections, get_taginfo, get_siginfo, get_file_type, "
            "get_clamavinfo. File downloads are password-protected ZIP archives."
        ),
    ),
    SourceRecord(
        name="Drebin (TU Berlin)",
        official_url="https://drebin.mlsec.org/",
        api_documentation_url=None,
        provides_apk_binaries=False,
        provides_malware_labels=False,
        label_provenance="N/A",
        download_mechanism="N/A",
        access_requirements=(
            "Academic access required. Contact drebin@mlsec.org. "
            "Original APK binary availability not confirmed."
        ),
        api_key_required=False,
        credential_available=False,
        credential_env_var=None,
        credential_source=None,
        can_download_without_credential=False,
        restrictions=[
            "Academic access only",
            "Original APK binary availability not confirmed",
        ],
        usage_conditions=(
            "Contact drebin@mlsec.org for academic access approval."
        ),
        suitable_for_malware=False,
        suitable_for_benign=False,
        notes=(
            "Prior investigation found Drebin feature dataset available but not "
            "original APK binaries. Not suitable for this static APK pipeline."
        ),
    ),
    SourceRecord(
        name="F-Droid (official repo)",
        official_url="https://f-droid.org/",
        api_documentation_url=None,
        provides_apk_binaries=True,
        provides_malware_labels=False,
        label_provenance="Benign by construction: official open-source releases with published source code",
        download_mechanism="HTTPS GET to https://f-droid.org/repo/<apkName>",
        access_requirements="None. Direct download, no authentication required.",
        api_key_required=False,
        credential_available=True,
        credential_env_var=None,
        credential_source="None required",
        can_download_without_credential=True,
        restrictions=[],
        usage_conditions=(
            "F-Droid content is free software. APK download and redistribution "
            "for research analysis is permitted."
        ),
        suitable_for_malware=False,
        suitable_for_benign=True,
        notes=(
            "Already acquired: 250 benign F-Droid releases (published >= 2026-01-01) "
            "with hash verification against published index. See external_validation/"
            "manifests/final_manifest.json."
        ),
    ),
]


def abuse_ch_usage_conditions() -> str:
    return (
        "Free for community use under abuse.ch Fair Use Principles. "
        "Commercial use may require enhanced API subscription. "
        "Do not submit adware/PUPs as malware."
    )


def main() -> None:
    METADATA_DIR.mkdir(parents=True, exist_ok=True)

    report: dict[str, object] = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "sources_investigated": len(SOURCES),
        "sources_accessible_without_credential": sum(
            1 for s in SOURCES if s.can_download_without_credential
        ),
        "sources_with_available_credentials": sum(
            1 for s in SOURCES if s.credential_available
        ),
        "sources": [asdict(s) for s in SOURCES],
        "summary": {
            "androzoo": {
                "accessible": False,
                "blocked_reason": "No API key; requires institutional email application to androzoo@uni.lu",
                "required_action": "Send application email with name, institution, institutional email",
            },
            "malwarebazaar": {
                "accessible": False,
                "blocked_reason": "No Auth-Key; requires free registration at https://auth.abuse.ch/",
                "required_action": "Register at auth.abuse.ch, set MALWAREBAZAAR_AUTH_KEY env var",
            },
            "drebin": {
                "accessible": False,
                "blocked_reason": "Academic access required; original APK binaries not confirmed available",
                "required_action": "Contact drebin@mlsec.org for academic access",
            },
            "f_droid": {
                "accessible": True,
                "samples_acquired": 250,
                "location": "E:/MalGuard_External/android/external_validation/samples/benign/",
            },
        },
    }

    report_path = METADATA_DIR / "source_discovery_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Source discovery report written to: {report_path}")
    print(f"\nSources investigated: {len(SOURCES)}")
    print(f"Accessible without credential: {report['sources_accessible_without_credential']}")
    print(f"With available credentials: {report['sources_with_available_credentials']}")
    print("\nBLOCKED SOURCES:")
    for name in ("androzoo", "malwarebazaar", "drebin"):
        info = report["summary"][name]
        print(f"  {name}: BLOCKED - {info['blocked_reason']}")


if __name__ == "__main__":
    main()
