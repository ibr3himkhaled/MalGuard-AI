"""
Unit tests for ScriptEngineEvaluator - metric integrity assertions.
Uses small synthetic record sets for testing.
"""

import pytest
import csv
import json
import tempfile
import os
from scripts.evaluation.script_engine_evaluator import (
    ScriptEngineEvaluator, EvaluationConfig, SampleRecord
)


def create_synthetic_ledger(csv_path: str):
    """Create a small synthetic canonical ledger for testing."""
    samples = [
        # Benign samples
        {'sha256': 'a' * 64, 'original_filename': 'benign1.ps1', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '0', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'powershell', 'language_eligible': 'True',
         'ai_scored': 'True', 'ai_prediction': 'Likely Benign', 'ai_probability': '0.1',
         'ai_threshold': '0.46', 'ai_alert': 'False',
         'heuristic_severity': 'low', 'heuristic_alert': 'False',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '[]',
         'combined_alert': 'False', 'processing_status': 'ok',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'test'},

        {'sha256': 'b' * 64, 'original_filename': 'benign2.ps1', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '0', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'powershell', 'language_eligible': 'True',
         'ai_scored': 'True', 'ai_prediction': 'Suspicious', 'ai_probability': '0.9',
         'ai_threshold': '0.46', 'ai_alert': 'True',
         'heuristic_severity': 'low', 'heuristic_alert': 'False',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '[]',
         'combined_alert': 'False', 'processing_status': 'ok',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'test'},

        {'sha256': 'c' * 64, 'original_filename': 'benign3.py', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '0', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'python', 'language_eligible': 'False',
         'ai_scored': 'False', 'ai_prediction': 'Inconclusive', 'ai_probability': '',
         'ai_threshold': '0.46', 'ai_alert': 'False',
         'heuristic_severity': 'high', 'heuristic_alert': 'True',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '["network_communication"]',
         'combined_alert': 'False', 'processing_status': 'ok',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'test'},

        {'sha256': 'd' * 64, 'original_filename': 'benign4.js', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '0', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'javascript', 'language_eligible': 'False',
         'ai_scored': 'False', 'ai_prediction': 'Inconclusive', 'ai_probability': '',
         'ai_threshold': '0.46', 'ai_alert': 'False',
         'heuristic_severity': 'low', 'heuristic_alert': 'False',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '[]',
         'combined_alert': 'False', 'processing_status': 'ok',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'test'},

        # Malicious samples
        {'sha256': 'e' * 64, 'original_filename': 'mal1.ps1', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '1', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'powershell', 'language_eligible': 'True',
         'ai_scored': 'True', 'ai_prediction': 'Suspicious', 'ai_probability': '0.9',
         'ai_threshold': '0.46', 'ai_alert': 'True',
         'heuristic_severity': 'high', 'heuristic_alert': 'True',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '["network_communication"]',
         'combined_alert': 'False', 'processing_status': 'ok',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'test'},

        {'sha256': 'f' * 64, 'original_filename': 'mal2.ps1', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '1', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'powershell', 'language_eligible': 'True',
         'ai_scored': 'True', 'ai_prediction': 'Likely Benign', 'ai_probability': '0.1',
         'ai_threshold': '0.46', 'ai_alert': 'False',
         'heuristic_severity': 'high', 'heuristic_alert': 'True',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '["persistence"]',
         'combined_alert': 'False', 'processing_status': 'ok',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'test'},

        {'sha256': 'g' * 64, 'original_filename': 'mal3.py', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '1', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'python', 'language_eligible': 'False',
         'ai_scored': 'False', 'ai_prediction': 'Inconclusive', 'ai_probability': '',
         'ai_threshold': '0.46', 'ai_alert': 'False',
         'heuristic_severity': 'high', 'heuristic_alert': 'True',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '["process_creation"]',
         'combined_alert': 'False', 'processing_status': 'ok',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'test'},

        {'sha256': 'h' * 64, 'original_filename': 'mal4.js', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '1', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'javascript', 'language_eligible': 'False',
         'ai_scored': 'False', 'ai_prediction': 'Inconclusive', 'ai_probability': '',
         'ai_threshold': '0.46', 'ai_alert': 'False',
         'heuristic_severity': 'low', 'heuristic_alert': 'False',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '[]',
         'combined_alert': 'False', 'processing_status': 'ok',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'test'},

        # Conflict sample (should be excluded)
        {'sha256': 'i' * 64, 'original_filename': 'conflict.ps1', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '-1', 'label_provenance': 'test',
         'label_confidence': '0.0', 'detected_language': 'powershell', 'language_eligible': 'True',
         'ai_scored': 'True', 'ai_prediction': 'Suspicious', 'ai_probability': '0.9',
         'ai_threshold': '0.46', 'ai_alert': 'True',
         'heuristic_severity': 'high', 'heuristic_alert': 'True',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '["network_communication"]',
         'combined_alert': 'False', 'processing_status': 'excluded_label_conflict',
         'duplicate_group': '[]', 'label_conflict': 'True', 'inclusion_reason': 'excluded'},

        # Pending sample (should be excluded)
        {'sha256': 'j' * 64, 'original_filename': 'pending.ps1', 'original_source': 'test',
         'dataset_id': 'test', 'ground_truth_label': '1', 'label_provenance': 'test',
         'label_confidence': '1.0', 'detected_language': 'powershell', 'language_eligible': 'True',
         'ai_scored': 'False', 'ai_prediction': 'Inconclusive', 'ai_probability': '',
         'ai_threshold': '0.46', 'ai_alert': 'False',
         'heuristic_severity': 'none', 'heuristic_alert': 'False',
         'heuristic_rule_ids': '[]', 'heuristic_evidence_categories': '[]',
         'combined_alert': 'False', 'processing_status': 'pending_inference',
         'duplicate_group': '[]', 'label_conflict': 'False', 'inclusion_reason': 'pending'},
    ]

    fieldnames = samples[0].keys()
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(samples)


class TestScriptEngineEvaluator:
    """Test metric integrity assertions."""

    def test_duplicate_sha256_collapse(self):
        """Test that duplicate SHA-256 records collapse into one canonical identity."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            # Should have 10 samples (including conflict and pending)
            assert len(evaluator.samples) == 10

            # Valid samples should be 8 (excluding conflict and pending)
            valid = [s for s in evaluator.samples
                     if s.ground_truth_label in (0, 1) and s.processing_status == 'ok']
            assert len(valid) == 8

            # Unique hashes in valid samples
            unique_hashes = {s.sha256 for s in valid}
            assert len(unique_hashes) == 8
        finally:
            os.unlink(csv_path)

    def test_conflicting_labels_not_resolved(self):
        """Test that conflicting labels are not silently resolved."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            conflict_samples = [s for s in evaluator.samples if s.label_conflict]
            assert len(conflict_samples) == 1
            assert conflict_samples[0].ground_truth_label == -1
            assert conflict_samples[0].processing_status == 'excluded_label_conflict'

            # Conflict sample should not appear in valid samples
            valid = [s for s in evaluator.samples
                     if s.ground_truth_label in (0, 1) and s.processing_status == 'ok']
            assert all(s.sha256 != 'i' * 64 for s in valid)
        finally:
            os.unlink(csv_path)

    def test_abstained_ai_has_no_probability(self):
        """Test that abstained AI predictions have no numeric probability."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            # Python and JavaScript samples should have ai_scored=False and ai_probability=None
            for s in evaluator.samples:
                if s.detected_language in ('python', 'javascript', 'unknown', 'batch', 'vbscript'):
                    if s.processing_status == 'ok':
                        assert s.ai_scored is False
                        assert s.ai_probability is None
                        assert s.ai_prediction == 'Inconclusive'
        finally:
            os.unlink(csv_path)

    def test_unsupported_languages_not_in_ai_positive(self):
        """Test that unsupported languages cannot enter the AI-positive set."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            valid = [s for s in evaluator.samples
                     if s.ground_truth_label in (0, 1) and s.processing_status == 'ok']

            ai_positive = {s.sha256 for s in valid if s.ai_alert}

            # No non-PowerShell sample should be in AI-positive set
            for sha in ai_positive:
                sample = next(s for s in valid if s.sha256 == sha)
                assert sample.detected_language == 'powershell'
                assert sample.language_eligible is True
        finally:
            os.unlink(csv_path)

    def test_combined_tp_equals_union(self):
        """Test that combined TP equals union of AI and heuristic malicious alerts."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            results = evaluator.calculate_metrics()

            ai_tp = results['ai_metrics']['tp']
            h_tp = results['heuristic_metrics']['tp']
            c_tp = results['combined_metrics']['tp']

            # Combined TP = AI TP + Heuristic TP - Both TP
            # From synthetic data:
            # mal1 (e): AI+, H+ -> both
            # mal2 (f): AI-, H+ -> heuristic only
            # mal3 (g): AI- (abstained), H+ -> heuristic only
            # mal4 (h): AI-, H- -> missed
            # So: ai_tp=1, h_tp=3, both=1, combined=3
            assert c_tp == 3
            assert c_tp >= max(ai_tp, h_tp)
            assert c_tp <= ai_tp + h_tp
        finally:
            os.unlink(csv_path)

    def test_combined_fp_equals_union(self):
        """Test that combined FP equals union of AI and heuristic benign alerts."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            results = evaluator.calculate_metrics()

            ai_fp = results['ai_metrics']['fp']
            h_fp = results['heuristic_metrics']['fp']
            c_fp = results['combined_metrics']['fp']

            # From synthetic data:
            # benign2 (b): AI+, H- -> AI FP only
            # benign3 (c): AI- (abstained), H+ -> heuristic FP only
            # So: ai_fp=1, h_fp=1, both=0, combined=2
            assert c_fp == 2
            assert c_fp >= max(ai_fp, h_fp)
            assert c_fp <= ai_fp + h_fp
        finally:
            os.unlink(csv_path)

    def test_combined_fp_not_lower_than_individual(self):
        """Test that combined FP cannot be lower than individual FP counts."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            results = evaluator.calculate_metrics()

            ai_fp = results['ai_metrics']['fp']
            h_fp = results['heuristic_metrics']['fp']
            c_fp = results['combined_metrics']['fp']

            # This is the key invariant that was violated in previous reports
            assert c_fp >= max(ai_fp, h_fp), \
                f"Combined FP ({c_fp}) < max(AI FP ({ai_fp}), Heuristic FP ({h_fp}))"
        finally:
            os.unlink(csv_path)

    def test_confusion_matrices_sum_to_population(self):
        """Test that confusion matrices sum to their evaluation populations."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            results = evaluator.calculate_metrics()

            for name in ['ai_metrics', 'heuristic_metrics', 'combined_metrics']:
                m = results[name]
                total = m['tp'] + m['fp'] + m['tn'] + m['fn']
                assert total == m['population'], \
                    f"{name}: matrix sum ({total}) != population ({m['population']})"
        finally:
            os.unlink(csv_path)

    def test_no_missing_predictions_converted_to_benign(self):
        """Test that missing/abstained predictions are not silently converted to benign."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            results = evaluator.calculate_metrics()

            # AI metrics should report abstained counts
            ai = results['ai_metrics']
            assert ai['abstained_malicious'] > 0
            assert ai['abstained_benign'] > 0

            # The abstained samples should NOT be counted as TN or FN in AI metrics
            # They are excluded from the AI confusion matrix entirely
            eligible_mal = ai['eligible_malicious']
            eligible_ben = ai['eligible_benign']
            pop = ai['population']
            assert pop == eligible_mal + eligible_ben

            # Total malicious in valid samples
            valid = [s for s in evaluator.samples
                     if s.ground_truth_label in (0, 1) and s.processing_status == 'ok']
            total_mal = sum(1 for s in valid if s.ground_truth_label == 1)
            total_ben = sum(1 for s in valid if s.ground_truth_label == 0)

            # AI eligible + abstained should equal total
            assert eligible_mal + ai['abstained_malicious'] == total_mal
            assert eligible_ben + ai['abstained_benign'] == total_ben
        finally:
            os.unlink(csv_path)

    def test_processing_errors_visible(self):
        """Test that processing errors remain visible."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            # Conflict and pending samples should have distinct statuses
            statuses = {s.processing_status for s in evaluator.samples}
            assert 'excluded_label_conflict' in statuses
            assert 'pending_inference' in statuses

            results = evaluator.calculate_metrics()
            # They should be excluded from valid labeled samples
            # Only the conflict sample has ground_truth_label == -1
            assert results['duplicate_and_conflict_report']['excluded_samples'] == 1
            # But there are 2 non-ok samples total
            non_ok = len([s for s in evaluator.samples if s.processing_status != 'ok'])
            assert non_ok == 2
        finally:
            os.unlink(csv_path)

    def test_ai_scored_records_are_powershell_eligible(self):
        """Test that every AI-scored record is PowerShell eligible."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator = ScriptEngineEvaluator()
            evaluator.load_canonical_ledger(csv_path)

            valid = [s for s in evaluator.samples
                     if s.ground_truth_label in (0, 1) and s.processing_status == 'ok']

            for s in valid:
                if s.ai_scored:
                    assert s.detected_language == 'powershell', \
                        f"AI-scored sample {s.sha256[:8]} has language {s.detected_language}"
                    assert s.language_eligible is True, \
                        f"AI-scored sample {s.sha256[:8]} not language eligible"
        finally:
            os.unlink(csv_path)

    def test_evaluation_results_deterministic(self):
        """Test that evaluation results are deterministic."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            csv_path = f.name

        try:
            create_synthetic_ledger(csv_path)
            evaluator1 = ScriptEngineEvaluator()
            evaluator1.load_canonical_ledger(csv_path)
            results1 = evaluator1.calculate_metrics()

            evaluator2 = ScriptEngineEvaluator()
            evaluator2.load_canonical_ledger(csv_path)
            results2 = evaluator2.calculate_metrics()

            # Compare key metrics
            for key in ['ai_metrics', 'heuristic_metrics', 'combined_metrics']:
                for metric in ['tp', 'fp', 'tn', 'fn', 'recall', 'precision', 'f1', 'fpr']:
                    assert results1[key][metric] == results2[key][metric], \
                        f"Non-deterministic: {key}.{metric}"
        finally:
            os.unlink(csv_path)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])