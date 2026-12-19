from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any

from .limits import LimitGuard
from .models import (
    DecodingLayer,
    DeobfuscationFinding,
    DeobfuscationLimits,
    DeobfuscationResult,
    DeobfuscationStatus,
)
from . import javascript, powershell, vbscript, vba


_LANG_MODULES = {
    "powershell": powershell,
    "javascript": javascript,
    "vbscript": vbscript,
    "vba": vba,
}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _sha256_of_file(path: Path, max_bytes: int) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            remaining = max_bytes
            while remaining > 0:
                chunk = fh.read(min(65536, remaining))
                if not chunk:
                    break
                h.update(chunk)
                remaining -= len(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _safe_text(value: bytes | str, max_bytes: int) -> tuple[str | None, bool]:
    if isinstance(value, bytes):
        raw = value[:max_bytes]
        truncated = len(value) > max_bytes
    else:
        encoded = value.encode("utf-8", errors="replace")
        truncated = len(encoded) > max_bytes
        raw = encoded[:max_bytes]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")
    return text, truncated


def _is_usable_script_text(text: str) -> bool:
    """Whether decoded text looks like recoverable script, not binary bytes.

    ``_safe_text`` falls back to latin-1, so arbitrary bytes always produce a
    string. A decoded blob made mostly of control/non-ASCII bytes is a
    byte-level decode, not recovered script; counting it as successful script
    recovery would overstate what was learned.
    """
    chars = [ch for ch in text if not ch.isspace()]
    if not chars:
        return False
    printable = sum(1 for ch in chars if 0x20 <= ord(ch) < 0x7F)
    return printable / len(chars) >= 0.6


_SCRIPT_LANG_BY_EXT = {
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".psd1": "powershell",
    ".bat": "batch",
    ".cmd": "batch",
    ".js": "javascript",
    ".jse": "javascript",
    ".vbs": "vbscript",
    ".vbe": "vbscript",
    ".wsf": "javascript",  # WSF may contain JS/VBS; we detect by content below.
}


class DeobfuscationEngine:
    def __init__(self, limits: DeobfuscationLimits | None = None):
        self.limits = (limits or DeobfuscationLimits()).clamp()

    def deobfuscate_file(
        self,
        file_path: Path,
        *,
        file_type: str,
        analysis_id: str | None = None,
    ) -> DeobfuscationResult | None:
        suffix = file_path.suffix.lower()
        if file_type == "script" or suffix in _SCRIPT_LANG_BY_EXT:
            return self._deobfuscate_script_file(file_path, file_type=file_type, analysis_id=analysis_id)
        if file_type in {"ooxml", "legacy_office"} or suffix in {".docm", ".xlsm", ".pptm", ".doc", ".xls", ".ppt"}:
            return self._deobfuscate_office_file(file_path, file_type=file_type, analysis_id=analysis_id)
        return None

    def _deobfuscate_script_file(self, file_path: Path, *, file_type: str, analysis_id: str | None) -> DeobfuscationResult:
        suffix = file_path.suffix.lower()
        lang = _SCRIPT_LANG_BY_EXT.get(suffix)
        try:
            data = file_path.read_bytes()[: self.limits.max_input_bytes]
        except OSError as exc:
            return DeobfuscationResult(
                analysis_id=analysis_id,
                file_type=file_type,
                detected_language=lang,
                original_hash="",
                status=DeobfuscationStatus.FAILED,
                errors=[f"read failed: {type(exc).__name__}"],
            )
        text, _ = _safe_text(data, self.limits.max_input_bytes)
        if lang == "javascript" and suffix == ".wsf":
            # WSF can host VBScript or JScript; pick by simple markers.
            lower = (text or "").lower()
            if "vbscript" in lower or "wscript" in lower and "createobject" in lower:
                lang = "vbscript"
        if lang is None:
            # Content-first classifier, the same one the script analyzer and ML
            # routing use. A substring such as ``powershell`` inside a Batch
            # wrapper must not decide the file language.
            lang = self._detect_script_language(text or "")
        primary = lang or "unknown"
        from malguard.analyzers.script.features import detect_embedded_interpreters

        embedded = detect_embedded_interpreters(text or "", primary)
        return self.deobfuscate_content(
            data,
            file_type=file_type,
            detected_language=primary,
            primary_language=primary,
            embedded_interpreters=embedded,
            analysis_id=analysis_id,
            source_location=file_path.name,
        )

    def _detect_script_language(self, text: str) -> str | None:
        try:
            from malguard.ml.script_features import detect_script_type

            detected, _score, _evidence = detect_script_type(
                text.encode("utf-8", errors="replace"), "script"
            )
        except Exception:  # noqa: BLE001 - detection failure is not a guess
            return None
        return None if detected in {"", "unknown"} else detected

    def _deobfuscate_office_file(self, file_path: Path, *, file_type: str, analysis_id: str | None) -> DeobfuscationResult:
        original_hash = _sha256_of_file(file_path, self.limits.max_input_bytes)
        result = DeobfuscationResult(
            analysis_id=analysis_id,
            file_type=file_type,
            # Only set once the package itself evidences a VBA project. A
            # macro-free DOCX must not claim a detected language.
            detected_language=None,
            original_hash=original_hash,
        )
        start = time.monotonic()
        try:
            extraction = (
                vba.extract_ooxml_vba(file_path)
                if file_type == "ooxml"
                else vba.extract_legacy_office_vba(file_path)
            )
        except vba.VbaExtractionUnavailable as exc:
            result.status = DeobfuscationStatus.FAILED
            result.vba_inspection = (
                "malformed" if getattr(exc, "malformed", False) else "parser_unavailable"
            )
            result.errors.append(f"vba inspection incomplete: {exc}")
            result.processing_ms = (time.monotonic() - start) * 1000
            return result
        except Exception as exc:  # noqa: BLE001
            result.status = DeobfuscationStatus.FAILED
            result.vba_inspection = "failed"
            result.errors.append(f"vba extraction failed: {type(exc).__name__}")
            result.processing_ms = (time.monotonic() - start) * 1000
            return result
        if not extraction.macros_present:
            result.vba_inspection = (
                "inspected" if extraction.inspected else "absent"
            )
            result.warnings.append(
                "VBA project absent: the parser inspected the package and found "
                "no macros"
                if extraction.inspected
                else (
                    "VBA project absent: package membership names no VBA "
                    "project (source not inspected: parser unavailable)"
                )
            )
            result.processing_ms = (time.monotonic() - start) * 1000
            return result
        result.detected_language = "vba"
        result.primary_language = "vba"
        result.embedded_interpreters = []
        result.vba_inspection = "inspected"
        if extraction.incomplete_reason:
            # The package proves a VBA project is there; only its source could
            # not be read. That is a limitation of this build, not a failure of
            # the file: report it as unsupported with the reason attached, so a
            # .docm/.xlsm/.pptm does not read as an engine error on exactly the
            # formats that carry macros.
            result.status = DeobfuscationStatus.UNSUPPORTED
            # A parser that never ran is a missing dependency, not a partial
            # reading of the project: the record must say which one happened.
            result.vba_inspection = (
                "incomplete" if extraction.inspected else "parser_unavailable"
            )
            result.warnings.append(extraction.incomplete_reason)
            result.processing_ms = (time.monotonic() - start) * 1000
            return result
        streams = extraction.streams

        # Analyze each macro stream independently with shared limits budget.
        guard = LimitGuard(self.limits)
        guard.state.started_at = start
        aggregate_decoded = []
        for loc, code in streams:
            if not guard.check_time() or guard.state.attempts >= self.limits.max_decode_attempts:
                guard.state.limit_reached = guard.state.limit_reached or "time"
                break
            sub = self.deobfuscate_content(
                code,
                file_type=file_type,
                detected_language="vba",
                analysis_id=analysis_id,
                source_location=loc,
            )
            # Merge sub result into aggregate
            result.obfuscation_detected = result.obfuscation_detected or sub.obfuscation_detected
            result.decoded = result.decoded or sub.decoded
            result.partially_decoded = result.partially_decoded or sub.partially_decoded
            result.depth_reached = max(result.depth_reached, sub.depth_reached)
            result.techniques_applied.extend(sub.techniques_applied)
            result.transformation_sequence.extend([f"{loc}:{t}" for t in sub.transformation_sequence])
            result.layers.extend(sub.layers)
            result.findings.extend(sub.findings)
            result.warnings.extend(sub.warnings)
            result.errors.extend(sub.errors)
            result.decode_attempts += sub.decode_attempts
            if sub.decoded_content:
                aggregate_decoded.append(f"/* {loc} */\n{sub.decoded_content}")
            if sub.limit_reached:
                result.limit_reached = sub.limit_reached
                guard.state.limit_reached = sub.limit_reached
                break
        if aggregate_decoded:
            joined = "\n\n".join(aggregate_decoded)
            joined, trunc = _safe_text(joined, self.limits.max_decoded_bytes)
            result.decoded_content = joined
            result.decoded_hash = _sha256_text(joined or "")
            result.decoded_size = len((joined or "").encode("utf-8", errors="replace"))
            if trunc:
                result.partially_decoded = True
                result.limit_reached = result.limit_reached or "decoded_size"
                result.warnings.append("aggregated decoded VBA output truncated to max_decoded_bytes")
        if result.limit_reached and (result.decoded or result.partially_decoded):
            result.status = DeobfuscationStatus.PARTIAL
        elif result.limit_reached:
            result.status = DeobfuscationStatus.LIMIT_REACHED
        elif result.decoded:
            result.status = DeobfuscationStatus.SUCCESS if not result.partially_decoded else DeobfuscationStatus.PARTIAL
        elif any(f.status == DeobfuscationStatus.UNSUPPORTED for f in result.findings):
            result.status = DeobfuscationStatus.UNSUPPORTED
        elif result.obfuscation_detected:
            result.status = DeobfuscationStatus.DETECTED
        result.processing_ms = (time.monotonic() - start) * 1000
        return result

    def deobfuscate_content(
        self,
        content: bytes | str,
        *,
        file_type: str,
        detected_language: str | None,
        analysis_id: str | None = None,
        source_location: str | None = None,
        primary_language: str | None = None,
        embedded_interpreters: list[str] | None = None,
    ) -> DeobfuscationResult:
        guard = LimitGuard(self.limits)
        text, truncated = _safe_text(content, self.limits.max_input_bytes)
        original_hash = _sha256_text(text or "")
        primary = primary_language or detected_language
        # The decoder language is a separate fact from the content language: a
        # Batch wrapper whose body verifiably calls PowerShell is decoded with
        # the PowerShell table without becoming a PowerShell file.
        decoder: str | None
        if (primary or "").lower() in _LANG_MODULES:
            decoder = (primary or "").lower()
        elif embedded_interpreters:
            decoder = str(embedded_interpreters[0]).lower()
        else:
            decoder = None
        result = DeobfuscationResult(
            analysis_id=analysis_id,
            file_type=file_type,
            detected_language=primary,
            primary_language=primary,
            embedded_interpreters=(
                list(embedded_interpreters)
                if embedded_interpreters is not None
                else None
            ),
            decoder_language=decoder,
            original_hash=original_hash,
            source_location=source_location,
        )
        start = time.monotonic()
        if text is None:
            result.status = DeobfuscationStatus.FAILED
            result.errors.append("input could not be decoded as text")
            result.processing_ms = (time.monotonic() - start) * 1000
            return result
        if truncated:
            result.warnings.append("input truncated to max_input_bytes")
            result.limit_reached = "input_size"
            result.status = DeobfuscationStatus.PARTIAL
            result.obfuscation_detected = True
            result.partially_decoded = True

        lang = decoder or ""
        mod = _LANG_MODULES.get(lang)
        if mod is None:
            result.processing_ms = (time.monotonic() - start) * 1000
            return result

        try:
            techniques = list(mod.detect(text))
        except Exception as exc:  # noqa: BLE001 - never crash analysis
            result.status = DeobfuscationStatus.FAILED
            result.errors.append(f"detection failed: {type(exc).__name__}")
            result.processing_ms = (time.monotonic() - start) * 1000
            return result

        if not techniques:
            result.processing_ms = (time.monotonic() - start) * 1000
            return result

        result.obfuscation_detected = True
        result.status = DeobfuscationStatus.DETECTED
        result.findings.append(
            DeobfuscationFinding(
                finding_type="obfuscation_detected",
                severity="informational",
                description=f"Obfuscation indicators detected: {', '.join(sorted(set(techniques)))}",
                technique=sorted(set(techniques))[0],
                status=DeobfuscationStatus.DETECTED,
                source="original",
                location=source_location,
                details={"techniques": sorted(set(techniques))},
            )
        )

        current = text
        seen_hashes = {original_hash}
        depth = 0
        while depth < self.limits.max_depth and guard.check_time():
            if guard.depth_reached(depth + 1):
                break
            try:
                decodes = list(mod.decode(current, guard))
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"decode failed: {type(exc).__name__}")
                result.status = DeobfuscationStatus.FAILED if not result.decoded else DeobfuscationStatus.PARTIAL
                break
            if not decodes:
                break
            progressed = False
            for technique, output, status, loc, warnings in decodes:
                if status == DeobfuscationStatus.UNSUPPORTED:
                    result.findings.append(
                        DeobfuscationFinding(
                            finding_type="unsupported_expression",
                            severity="low",
                            description=f"Detected {technique} but expression is not safely resolvable statically",
                            technique=technique,
                            status=status,
                            source="original" if depth == 0 else "decoded",
                            location=loc or source_location,
                        )
                    )
                    result.warnings.extend(warnings)
                    result.layers.append(
                        DecodingLayer(
                            technique=technique,
                            status=status,
                            input_hash=_sha256_text(current),
                            output_hash=None,
                            input_size=len(current.encode("utf-8", errors="replace")),
                            depth=depth + 1,
                            source_location=loc or source_location,
                            details="unsupported or non-literal expression",
                            warnings=list(warnings),
                        )
                    )
                    continue

                if status != DeobfuscationStatus.SUCCESS:
                    continue
                out_text, out_trunc = _safe_text(output, self.limits.max_decoded_bytes)
                if out_text is None:
                    continue
                out_hash = _sha256_text(out_text)
                if out_hash in seen_hashes:
                    result.warnings.append(f"repeated decoded content blocked at depth {depth + 1}")
                    result.limit_reached = result.limit_reached or "repeated_content"
                    continue
                if guard.output_too_large(len(out_text.encode("utf-8", errors="replace"))):
                    result.warnings.append("decoded output exceeded max_decoded_bytes")
                    result.partially_decoded = True
                    break
                if out_trunc:
                    result.warnings.append("decoded output truncated to max_decoded_bytes")
                    result.partially_decoded = True
                    result.limit_reached = result.limit_reached or "decoded_size"

                depth += 1
                result.depth_reached = depth
                result.decoded = True
                result.techniques_applied.append(technique)
                result.transformation_sequence.append(technique)
                result.layers.append(
                    DecodingLayer(
                        technique=technique,
                        status=DeobfuscationStatus.SUCCESS,
                        input_hash=_sha256_text(current),
                        output_hash=out_hash,
                        input_size=len(current.encode("utf-8", errors="replace")),
                        output_size=len(out_text.encode("utf-8", errors="replace")),
                        depth=depth,
                        source_location=loc or source_location,
                        details="static decode",
                        warnings=list(warnings),
                    )
                )
                result.findings.append(
                    DeobfuscationFinding(
                        finding_type="content_decoded",
                        severity="informational",
                        description=f"Decoded content using {technique}",
                        technique=technique,
                        status=DeobfuscationStatus.SUCCESS,
                        source="decoded",
                        location=loc or source_location,
                        details={"depth": depth, "output_hash": out_hash},
                    )
                )
                current = out_text
                seen_hashes.add(out_hash)
                progressed = True
                if guard.depth_reached(depth + 1):
                    break
                # Recurse on the new current content.
                break
            if not progressed:
                break
            if guard.state.limit_reached:
                break

        if result.decoded:
            result.decoded_content = current
            result.decoded_hash = _sha256_text(current)
            result.decoded_size = len(current.encode("utf-8", errors="replace"))
            result.decoded_usable_text = _is_usable_script_text(current)
            if not result.decoded_usable_text:
                result.decoded_content_language_reason = "decoded_bytes_not_usable_text"
                result.warnings.append(
                    "decoded bytes are not usable script text; byte-level "
                    "decoding only (hash and size preserved)"
                )
            else:
                result.decoded_content_language_reason = "usable_decoded_text"
                decoded_language = self._detect_script_language(current)
                if decoded_language is not None:
                    result.decoded_content_language = decoded_language
                else:
                    # Usable text whose language the classifier cannot name is
                    # not given a guessed identity.
                    result.decoded_content_language_reason = (
                        "usable_decoded_text_language_unknown"
                    )
        if guard.state.limit_reached:
            result.limit_reached = guard.state.limit_reached
            if result.decoded:
                result.status = DeobfuscationStatus.PARTIAL
                result.partially_decoded = True
            elif result.partially_decoded or truncated:
                result.status = DeobfuscationStatus.LIMIT_REACHED
                result.partially_decoded = True
            else:
                result.status = DeobfuscationStatus.LIMIT_REACHED
            result.findings.append(
                DeobfuscationFinding(
                    finding_type="safety_limit_reached",
                    severity="low",
                    description=f"Deobfuscation stopped at safety limit: {result.limit_reached}",
                    status=DeobfuscationStatus.LIMIT_REACHED,
                    source="original",
                    location=source_location,
                    details={"limit": result.limit_reached},
                )
            )
        elif result.decoded:
            if not result.decoded_usable_text:
                # A byte decode that cannot be read as text/script is not a
                # successful text recovery; it stays a detection observation.
                result.status = DeobfuscationStatus.DETECTED
            elif result.partially_decoded:
                result.status = DeobfuscationStatus.PARTIAL
            else:
                result.status = DeobfuscationStatus.SUCCESS
        elif any(f.status == DeobfuscationStatus.UNSUPPORTED for f in result.findings):
            result.status = DeobfuscationStatus.UNSUPPORTED
        elif result.obfuscation_detected:
            result.status = DeobfuscationStatus.DETECTED

        result.decode_attempts = guard.state.attempts
        result.extracted_strings_count = guard.state.extracted_strings
        result.processing_ms = (time.monotonic() - start) * 1000
        return result


def deobfuscate_content(
    content: bytes | str,
    *,
    file_type: str,
    detected_language: str | None,
    analysis_id: str | None = None,
    source_location: str | None = None,
    primary_language: str | None = None,
    embedded_interpreters: list[str] | None = None,
    limits: DeobfuscationLimits | None = None,
) -> DeobfuscationResult:
    return DeobfuscationEngine(limits).deobfuscate_content(
        content,
        file_type=file_type,
        detected_language=detected_language,
        analysis_id=analysis_id,
        source_location=source_location,
        primary_language=primary_language,
        embedded_interpreters=embedded_interpreters,
    )
