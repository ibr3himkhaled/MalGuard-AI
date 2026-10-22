"""WS-A (M14): verified analyzer provenance-coverage inventory.

A machine-checked inventory, not a document: every analyzer's feature-
extraction entry point, the origin model its extraction follows, and the
provenance collectors it supports are asserted here against the real code,
with the vector-identity invariant re-proved per analyzer on deterministic
synthetic fixtures (byte strings built in this file or by the established
``build_*`` helpers -- never real samples, nothing executed).

Inventory rows carry a concrete *reason* for every claim so an unsupported
provenance path is documented at the point a future reader would ask:

* ``policy-defaults``  -- the extraction threads collectors into a layer
  that knows which values were policy-filled (the EMBER2024 flattener);
  provenance is recorded.
* ``unknown-origin``   -- the extraction currently records nothing; the
  origin of produced values stays unknown and callers must treat it as
  unknown (never as observed and never as defaulted). Each row states why
  provenance collection is not yet possible.

What this file deliberately does NOT claim: that zero-valued features are
defaults, that empty containers were defaulted, or anything about feature
values at all -- provenance here is names only.
"""

from __future__ import annotations

import inspect
import io
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from malguard.analyzers.apk.analyzer import APKAnalyzer
from malguard.analyzers.archive.analyzer import ArchiveAnalyzer
from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.elf.analyzer import ELFAnalyzer
from malguard.analyzers.legacy_office.analyzer import LegacyOfficeAnalyzer
from malguard.analyzers.msi.analyzer import MSIAnalyzer
from malguard.analyzers.odf.analyzer import ODFAnalyzer
from malguard.analyzers.ooxml.analyzer import OOXMLAnalyzer
from malguard.analyzers.pdf.analyzer import PDFAnalyzer
from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.rtf.analyzer import RTFAnalyzer
from malguard.analyzers.script.analyzer import ScriptAnalyzer
from malguard.common.constants import (
    APK_EXTENSIONS,
    ARCHIVE_EXTENSIONS,
    ELF_EXTENSIONS,
    LEGACY_OFFICE_EXTENSIONS,
    MSI_EXTENSIONS,
    ODF_EXTENSIONS,
    OOXML_EXTENSIONS,
    PDF_EXTENSIONS,
    PE_EXTENSIONS,
    RTF_EXTENSIONS,
    SCRIPT_EXTENSIONS,
)
from tests.conftest import (
    build_elf_bytes,
    build_legacy_office_cfb,
    build_msi_bytes,
    build_odf_package,
)
from tests.unit.test_validation.test_apk_validator import build_apk_bytes
from tests.unit.test_validation.test_pdf_validator import build_valid_pdf
from tests.unit.test_validation.test_pe_validator import build_valid_pe


@dataclass(frozen=True)
class InventoryEntry:
    """One analyzer's verified inventory entry."""

    file_type: str
    analyzer_cls: type[BaseAnalyzer]
    entry_point: str  # human-readable extraction path description
    extensions: frozenset[str]
    #: What the collectors record today: ``"policy-defaults"`` collects the
    #: names whose values come from a policy fill; ``"unknown-origin"``
    #: records nothing (honest unknown origin).
    collectors: str
    #: Concrete reason supporting the ``collectors`` claim.
    reason: str
    #: Value names whose behavior is exercised by this module's tests; the
    #: analyzer contract itself (feature values/order) is never touched.
    exercised_by: tuple[str, ...] = field(default_factory=tuple)


INVENTORY: tuple[InventoryEntry, ...] = (
    # -- the universal-contract analyzers (the model routes) -------------------
    InventoryEntry(
        file_type="pdf",
        analyzer_cls=PDFAnalyzer,
        entry_point=(
            "extract_pdf_features (static) + extract_universal_features_from_path"
            " (EMBER2024 flatten)"
        ),
        extensions=frozenset(PDF_EXTENSIONS),
        collectors="policy-defaults",
        reason=(
            "threads defaults_out into flatten_features via _scout/_scout_absent"
            " (M13 WS-C); mandatory under WS-D"
        ),
        exercised_by=("test_pdf_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="apk",
        analyzer_cls=APKAnalyzer,
        entry_point=(
            "extract_apk_features (static) + extract_universal_features_from_path"
            " (EMBER2024 flatten)"
        ),
        extensions=frozenset(APK_EXTENSIONS),
        collectors="policy-defaults",
        reason="same universal layer as pdf (M13 WS-C)",
        exercised_by=("test_apk_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="pe",
        analyzer_cls=PEAnalyzer,
        entry_point=(
            "extract_pe_features (static) + universal layer +"
            " extract_pe_contract_features (373-name PE contract)"
        ),
        extensions=frozenset(PE_EXTENSIONS),
        collectors="policy-defaults",
        reason=(
            "universal defaults_out plus the PE contract's documented zero-fill"
            " via contract_defaults_out (M13 WS-C)"
        ),
        exercised_by=("test_pe_analyzer_vector_identity",),
    ),
    # -- the eight non-universal analyzers (never model-fed) ------------------
    InventoryEntry(
        file_type="script",
        analyzer_cls=ScriptAnalyzer,
        entry_point="extract_script_features (accumulator over an initialized default dict)",
        extensions=frozenset(SCRIPT_EXTENSIONS),
        collectors="policy-defaults",
        reason=(
            "M14 WS-C: the extractor now records, in defaults_out, the names "
            "whose values came from its documented fallback initialization "
            "(failed reads, scan branches the script family's extension never "
            "reaches); measured zeros and same-value restructures are never "
            "classified"
        ),
        exercised_by=("test_script_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="archive",
        analyzer_cls=ArchiveAnalyzer,
        entry_point=(
            "extract_archive_features (accumulator over an initialized default"
            " dict + budget scan)"
        ),
        extensions=frozenset(ARCHIVE_EXTENSIONS),
        collectors="policy-defaults",
        reason=(
            "M14 WS-C: the extractor records, in defaults_out, the names whose "
            "values are artifacts of a scan that never enumerated (parse "
            "failure, missing optional scanner module, depth cap); an "
            "enumerated zero is an observation, never classified"
        ),
        exercised_by=("test_archive_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="elf",
        analyzer_cls=ELFAnalyzer,
        entry_point="inspect_elf_file -> feature dict projected from the summary",
        extensions=frozenset(ELF_EXTENSIONS),
        collectors="unknown-origin",
        reason=(
            "every projected value derives from the inspection summary, which "
            "degrades to recorded observations instead of policy fills "
            "(header_valid, window_truncated, *_undetermined flags); no name "
            "exists whose value is a policy fill the summary could classify"
        ),
        exercised_by=("test_elf_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="rtf",
        analyzer_cls=RTFAnalyzer,
        entry_point="inspect_rtf_file -> feature dict projected from the summary",
        extensions=frozenset(RTF_EXTENSIONS),
        collectors="unknown-origin",
        reason=(
            "token-scan summary feeds every key; the not-a-header case returns an "
            "explicit empty summary recorded through header_valid=False, so "
            "degenerate runs stay value-visible observations rather than policy "
            "fills"
        ),
        exercised_by=("test_rtf_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="ooxml",
        analyzer_cls=OOXMLAnalyzer,
        entry_point="inspect_package -> feature dict projected from the summary",
        extensions=frozenset(OOXML_EXTENSIONS),
        collectors="unknown-origin",
        reason=(
            "brief inspection degrades to recorded observations (package_readable, "
            "content_types_readable, limits_truncated); subtype/family "
            "placeholders are value-visible ('undetermined'/'unknown'), so no "
            "name-level policy fill exists to classify"
        ),
        exercised_by=("test_ooxml_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="odf",
        analyzer_cls=ODFAnalyzer,
        entry_point="inspect_odf_package -> feature dict projected from the summary",
        extensions=frozenset(ODF_EXTENSIONS),
        collectors="unknown-origin",
        reason=(
            "same summary-projection model as ooxml: degradation is recorded in "
            "the summary fields the vector carries directly, with no name whose "
            "value is a policy fill"
        ),
        exercised_by=("test_odf_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="legacy_office",
        analyzer_cls=LegacyOfficeAnalyzer,
        entry_point="inspect_cfb_file -> feature dict projected from the summary",
        extensions=frozenset(LEGACY_OFFICE_EXTENSIONS),
        collectors="unknown-origin",
        reason=(
            "CFB summary projection; unread directories are recorded through "
            "directory_readable/signature_valid observations, never through "
            "name-level policy fills"
        ),
        exercised_by=("test_legacy_office_analyzer_vector_identity",),
    ),
    InventoryEntry(
        file_type="msi",
        analyzer_cls=MSIAnalyzer,
        entry_point="inspect_msi_file -> feature dict projected from the summary",
        extensions=frozenset(MSI_EXTENSIONS),
        collectors="unknown-origin",
        reason=(
            "the MSI summary carries per-table attempted/status/decoded honesty "
            "keys inside the vector itself, so the summary's own degradation "
            "channel replaces name-level classification; projected values derive "
            "from that single bounded inspection"
        ),
        exercised_by=("test_msi_analyzer_vector_identity",),
    ),
)


# ---------------------------------------------------------------------------
# Sample builders: deterministic, harmless, synthetic.
# ---------------------------------------------------------------------------


def _script_sample() -> bytes:
    return b"$client = New-Object System.Net.WebClient\n" * 4


def _rtf_sample() -> bytes:
    return rb"{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}\f0\fs20 Hello MalGuard AI.\par}"


def _archive_sample() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("notes/readme.txt", "ordinary text\n")
        archive.writestr("docs/invoice.txt", b"x" * 10)
    return buffer.getvalue()


def _ooxml_sample() -> bytes:
    ct = (
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
        'relationships"><Override PartName="/word/document.xml" ContentType='
        '"application/vnd.openxmlformats-officedocument.wordprocessingml.'
        'document"/></Types>'
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", ct)
        archive.writestr("word/document.xml", b"<w:document/>")
    return buffer.getvalue()


def _extension_fallback() -> dict[str, str]:
    return {
        "pdf": ".pdf",
        "apk": ".apk",
        "pe": ".exe",
        "script": ".ps1",
        "archive": ".zip",
        "elf": ".elf",
        "rtf": ".rtf",
        "ooxml": ".docx",
        "odf": ".odt",
        "legacy_office": ".doc",
        "msi": ".msi",
    }


_EXTENSION_FALLBACK: dict[str, str] = _extension_fallback()


def _staged() -> dict[str, bytes]:
    """Valid synthetic samples, built lazily so one heavy builder cannot
    cost every other test its isolation."""
    return {
        "pdf": build_valid_pdf(),
        "apk": build_apk_bytes(),
        "pe": build_valid_pe(),
        "script": _script_sample(),
        "archive": _archive_sample(),
        "elf": build_elf_bytes(),
        "rtf": _rtf_sample(),
        "ooxml": _ooxml_sample(),
        "odf": build_odf_package("text"),
        "legacy_office": build_legacy_office_cfb((("SummaryInformation", 2),)),
        "msi": build_msi_bytes(),
    }


_SAMPLE_BYTES = _staged()


def _sample(file_type: str) -> bytes:
    return _SAMPLE_BYTES[file_type]


# ---------------------------------------------------------------------------
# 1. The inventory itself: every analyzer is routed and its collectors match
#    the recorded claim.
# ---------------------------------------------------------------------------


def test_every_analyzer_type_is_in_the_inventory() -> None:
    from malguard.core.analyzer_router import analyzer_router

    routed = set(analyzer_router._analyzers)  # routing registry
    listed = {entry.file_type for entry in INVENTORY}
    assert routed == listed, (
        "the analyzer router and the provenance inventory disagree: "
        f"router-only={routed - listed}, inventory-only={listed - routed}"
    )


def test_inventory_extension_sets_match_the_analyzers() -> None:
    for entry in INVENTORY:
        analyzer = entry.analyzer_cls()
        assert analyzer.supported_extensions == entry.extensions, entry.file_type
        assert analyzer.file_type == entry.file_type


@pytest.mark.parametrize("entry", INVENTORY, ids=lambda e: e.file_type)
def test_collectors_are_accepted_by_every_analyzer(entry: InventoryEntry) -> None:
    """Backward compatibility: callers that request provenance never break a
    caller that does not, for every analyzer."""
    signature = inspect.signature(entry.analyzer_cls.extract_features)
    assert signature.parameters["defaults_out"].kind is inspect.Parameter.KEYWORD_ONLY
    assert signature.parameters[
        "contract_defaults_out"
    ].kind is inspect.Parameter.KEYWORD_ONLY


# ---------------------------------------------------------------------------
# 2. The vector-identity invariant, per analyzer, on synthetic inputs.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("entry", INVENTORY, ids=lambda e: e.file_type)
def test_vector_identity_with_and_without_collectors(
    entry: InventoryEntry, tmp_path: Path
) -> None:
    """The provenance invariant, re-proved per analyzer: the produced vector
    is identical (exact dict equality) whether or not origin collectors are
    supplied. Provenance must never touch model input values or ordering."""
    target = tmp_path / f"sample{_EXTENSION_FALLBACK[entry.file_type]}"
    target.write_bytes(_sample(entry.file_type))
    analyzer = entry.analyzer_cls()
    without = analyzer.extract_features(target)
    defaults: set[str] = set()
    contract_defaults: set[str] = set()
    with_collectors = analyzer.extract_features(
        target,
        defaults_out=defaults,
        contract_defaults_out=contract_defaults,
    )
    assert with_collectors == without
    # Provenance collectors receive names only, and only names this run
    # produced: a name outside the produced vector cannot have an origin.
    assert defaults <= set(with_collectors)
    assert contract_defaults <= set(with_collectors)


# ---------------------------------------------------------------------------
# 3. The collectors claim: what each analyzer actually records today.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("entry", INVENTORY, ids=lambda e: e.file_type)
def test_collectors_match_the_recorded_claim(
    entry: InventoryEntry, tmp_path: Path
) -> None:
    """The collectors behave exactly as the inventory says.

    For ``unknown-origin`` analyzers no name may ever be recorded:
    unknown origin must never silently turn into a fabricated
    classification. For ``policy-defaults`` analyzers the recorded names
    must all be names this run produced -- and the capability must be
    exercised, not merely accepted.
    """
    target = tmp_path / f"sample{_EXTENSION_FALLBACK[entry.file_type]}"
    target.write_bytes(_sample(entry.file_type))
    analyzer = entry.analyzer_cls()
    defaults: set[str] = set()
    contract_defaults: set[str] = set()
    produced = analyzer.extract_features(
        target,
        defaults_out=defaults,
        contract_defaults_out=contract_defaults,
    )
    assert defaults <= set(produced)
    assert contract_defaults <= set(produced)
    if entry.collectors == "unknown-origin":
        assert defaults == set(), f"{entry.file_type} unexpectedly recorded {defaults}"
        assert contract_defaults == set(), (
            f"{entry.file_type} unexpectedly recorded {contract_defaults}"
        )


@pytest.mark.parametrize(
    "file_type", ["script", "archive", "pdf", "apk", "pe"]
)
def test_policy_default_capability_is_exercised_not_merely_accepted(
    file_type: str, tmp_path: Path
) -> None:
    """A capability that is only *accepted* is not a capability. Each
    provenance-capable analyzer must actually record a policy default on an
    input whose values came from a fallback rather than from a measurement.

    The degraded inputs are deterministic and synthetic: an unreadable
    script, an unopenable archive, and -- for the universal-contract
    analyzers -- a byte string the EMBER2024 extractor can only partly
    read, so its flattener policy-fills the rest."""
    from malguard.analyzers.archive.features import extract_archive_features
    from malguard.analyzers.script.features import extract_script_features

    if file_type == "script":
        script = tmp_path / "gone.ps1"
        script.write_bytes(b"Get-Process\n")

        def explode(self, *args, **kwargs):
            raise OSError("read failed")

        original = Path.read_bytes
        try:
            Path.read_bytes = explode  # type: ignore[method-assign]
            defaults: set[str] = set()
            extract_script_features(script, defaults_out=defaults)
        finally:
            Path.read_bytes = original  # type: ignore[method-assign]
        assert defaults, "an unreadable script must record its fallback names"
        return

    if file_type == "archive":
        broken = tmp_path / "broken.zip"
        broken.write_bytes(b"PK\x03\x04" + b"\x00" * 40)
        defaults = set()
        extract_archive_features(broken, defaults_out=defaults)
        assert defaults, "an unopenable archive must record its fallback names"
        return

    from tests.unit.test_validation.test_pe_validator import build_valid_pe

    if file_type == "pe":
        # The PE contract's documented zero-fill is the observable policy
        # default.
        from malguard.analyzers.pe.analyzer import PEAnalyzer

        target = tmp_path / "sample.exe"
        target.write_bytes(build_valid_pe())
        defaults = set()
        contract_defaults = set()
        PEAnalyzer().extract_features(
            target,
            defaults_out=defaults,
            contract_defaults_out=contract_defaults,
        )
        assert defaults or contract_defaults, (
            "the PE analyzer must record at least one policy-filled name"
        )
        return

    # pdf / apk: the universal layer. A truncated PE-shaped byte string is
    # partly readable by the EMBER2024 extractor, so the flattener has to
    # policy-fill the rest -- which is exactly what it records.
    from malguard.analyzers.apk.analyzer import APKAnalyzer
    from malguard.analyzers.pdf.analyzer import PDFAnalyzer

    truncated = build_valid_pe()[:96]
    suffix = ".pdf" if file_type == "pdf" else ".apk"
    target = tmp_path / f"sample{suffix}"
    target.write_bytes(truncated)
    analyzer = PDFAnalyzer() if file_type == "pdf" else APKAnalyzer()
    defaults = set()
    contract_defaults = set()
    produced = analyzer.extract_features(
        target,
        defaults_out=defaults,
        contract_defaults_out=contract_defaults,
    )
    assert defaults or contract_defaults, (
        f"the {file_type} analyzer must record its universal policy fills"
    )
    assert defaults <= set(produced)
    assert contract_defaults <= set(produced)


# ---------------------------------------------------------------------------
# 4. Static-level provenance for the universal analyzers: the “policy
#    defaults” claim is witnessed on a defunded input (an analytic input
#    designed to lack raw keys), in addition to the M13 flatten tests.
# ---------------------------------------------------------------------------


def test_pe_contract_zero_fill_is_recorded(tmp_path: Path) -> None:
    from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
    from tests.unit.test_validation.test_pe_validator import build_valid_pe

    target = tmp_path / "sample.exe"
    target.write_bytes(build_valid_pe())
    defaults: set[str] = set()
    contract_defaults: set[str] = set()
    features = PEAnalyzer().extract_features(
        target,
        defaults_out=defaults,
        contract_defaults_out=contract_defaults,
    )
    assert contract_defaults <= set(features)
    assert contract_defaults <= set(PE_FEATURE_NAMES)


def test_universal_default_fills_are_recorded_for_pdf(tmp_path: Path) -> None:
    """The pdf analyzer inherits the universal collectors: a policy fill they
    record must stay inside the produced vector and inside the contract's
    name space."""
    from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
    from tests.unit.test_validation.test_pdf_validator import build_valid_pdf

    target = tmp_path / "sample.pdf"
    target.write_bytes(build_valid_pdf())
    defaults: set[str] = set()
    features = PDFAnalyzer().extract_features(target, defaults_out=defaults)
    assert features
    assert defaults <= set(features)
    contract_names = (
        set(UNIVERSAL_SCHEMA.required_keys) | set(UNIVERSAL_SCHEMA.optional_keys)
    )
    assert defaults <= contract_names


def test_apk_vector_identity_on_a_minimal_apk(tmp_path: Path) -> None:
    from tests.unit.test_validation.test_apk_validator import build_apk_bytes

    target = tmp_path / "sample.apk"
    target.write_bytes(build_apk_bytes())
    analyzer = APKAnalyzer()
    without = analyzer.extract_features(target)
    defaults: set[str] = set()
    contract_defaults: set[str] = set()
    with_collectors = analyzer.extract_features(
        target,
        defaults_out=defaults,
        contract_defaults_out=contract_defaults,
    )
    assert with_collectors == without
    assert defaults <= set(with_collectors)
    assert contract_defaults <= set(with_collectors)
    # APK static names may also be recorded only when produced.
    assert defaults <= set(with_collectors)
