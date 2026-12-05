"""Regression tests: a sidecar list is a claim, not evidence of a capability.

The capability reader used to promote every sidecar-listed subtype, dataset or
evaluation format to ``VALIDATED`` on list presence alone. These tests pin the
honest states that must be reported when no independently checkable evidence
reference or digest is recorded, while keeping real evidence-bearing metadata
validated.
"""

from __future__ import annotations

import unittest

from malguard.ml.capability import EvidenceState, ModelCapability
from malguard.ml.pe_subtypes import PESubtype, SubtypeDetection


def _sidecar(**provenance: object) -> dict:
    """A minimal PE sidecar; only the provenance evidence varies per test."""
    return {
        "name": "evidence_fixture",
        "version": "1.0",
        "target_analyzer": "pe",
        "supported_pe_subtypes": ["win32"],
        "provenance": dict(provenance),
    }


class SidecarListIsNotEvidence(unittest.TestCase):
    def test_a_listed_subtype_without_evidence_is_unvalidated_and_not_scored(self) -> None:
        capability = ModelCapability.from_sidecar(_sidecar())

        self.assertEqual(capability.supported_subtypes, (PESubtype.WIN32,))
        self.assertIs(capability.supported_subtypes_state, EvidenceState.UNVALIDATED)
        self.assertFalse(capability.can_score(PESubtype.WIN32))
        self.assertFalse(
            capability.supported_for_inference.covers_subtype(PESubtype.WIN32)
        )
        self.assertEqual(
            capability.to_dict()["supported_subtypes_state"], "unvalidated"
        )
        reason = capability.unsupported_reason(
            SubtypeDetection(PESubtype.WIN32, 332.0, 0.0, "unit test")
        )
        self.assertIn("unvalidated", reason)

    def test_other_list_only_axes_are_not_promoted(self) -> None:
        capability = ModelCapability.from_sidecar(
            _sidecar(
                training_datasets=["win32-corpus"],
                trained_formats=["pe"],
                evaluation_subtypes=["win32"],
                evaluation_formats=["pe"],
            )
        )

        self.assertIs(capability.training_datasets_state, EvidenceState.UNVALIDATED)
        self.assertIs(capability.trained_formats_state, EvidenceState.UNVALIDATED)
        self.assertIs(capability.evaluation_subtypes_state, EvidenceState.UNVALIDATED)
        self.assertIs(capability.evaluated_formats_state, EvidenceState.UNVALIDATED)
        self.assertIs(capability.trained_on.formats_state, EvidenceState.UNVALIDATED)
        self.assertIs(capability.evaluated_on.formats_state, EvidenceState.UNVALIDATED)

    def test_an_artifact_digest_alone_does_not_verify_capability(self) -> None:
        """The digest binds a file; it does not say what was measured on it."""
        capability = ModelCapability.from_sidecar(
            _sidecar(artifact_sha256="a" * 64)
        )

        self.assertIs(capability.supported_subtypes_state, EvidenceState.UNVALIDATED)
        self.assertFalse(capability.can_score(PESubtype.WIN32))


class SidecarEvidenceIsHonoured(unittest.TestCase):
    def test_an_evaluation_reference_validates_the_recorded_lists(self) -> None:
        capability = ModelCapability.from_sidecar(
            _sidecar(
                evaluation_evidence="experiments/win32/split_manifest.json",
                training_datasets=["win32-corpus-digest"],
                trained_formats=["pe"],
                evaluation_subtypes=["win32"],
                evaluation_formats=["pe"],
            )
        )

        self.assertIs(capability.supported_subtypes_state, EvidenceState.VALIDATED)
        self.assertIs(capability.training_datasets_state, EvidenceState.VALIDATED)
        self.assertIs(capability.trained_formats_state, EvidenceState.VALIDATED)
        self.assertIs(capability.evaluation_subtypes_state, EvidenceState.VALIDATED)
        self.assertIs(capability.evaluated_formats_state, EvidenceState.VALIDATED)
        self.assertTrue(capability.can_score(PESubtype.WIN32))

    def test_a_recorded_evidence_digest_validates_the_claim(self) -> None:
        capability = ModelCapability.from_sidecar(
            _sidecar(training_record_sha256="b" * 64, evaluation_subtypes=["win32"])
        )

        self.assertIs(capability.supported_subtypes_state, EvidenceState.VALIDATED)
        self.assertIs(capability.evaluation_subtypes_state, EvidenceState.VALIDATED)
        self.assertTrue(capability.can_score(PESubtype.WIN32))

    def test_a_metric_with_an_evidence_reference_counts_as_evidence(self) -> None:
        capability = ModelCapability.from_sidecar(
            _sidecar(
                metrics={
                    "test_roc_auc": {
                        "value": 0.99,
                        "evidence_class": "A",
                        "evidence": "experiments/win32/paired_evaluation.json",
                    }
                },
                evaluation_subtypes=["win32"],
            )
        )

        self.assertIs(capability.supported_subtypes_state, EvidenceState.VALIDATED)
        self.assertIs(capability.evaluation_subtypes_state, EvidenceState.VALIDATED)
        self.assertTrue(capability.can_score(PESubtype.WIN32))


if __name__ == "__main__":
    unittest.main()
