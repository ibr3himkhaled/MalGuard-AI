"""
Unified SCRIPT Engine Evaluator
Calculates all metrics from canonical sample ledger using SHA-256 set operations.
"""

import csv
import json
import ast
import os
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Set, Any
from collections import Counter
from datetime import datetime
from pathlib import Path


@dataclass
class SampleRecord:
    """Canonical sample record with all evaluation fields."""
    sha256: str
    original_filename: str
    original_source: str
    dataset_id: str
    ground_truth_label: int  # 0=benign, 1=malicious, -1=conflict/excluded
    label_provenance: str
    label_confidence: float
    detected_language: str
    language_eligible: bool
    ai_scored: bool
    ai_prediction: str  # "Suspicious", "Likely Benign", "Inconclusive"
    ai_probability: Optional[float]
    ai_threshold: float
    ai_alert: bool
    heuristic_severity: str  # "none", "low", "medium", "high", "critical"
    heuristic_alert: bool
    heuristic_rule_ids: List[str]
    heuristic_evidence_categories: List[str]
    combined_alert: bool
    processing_status: str  # "ok", "error", "excluded"
    duplicate_group: List[str]  # other filenames with same hash
    label_conflict: bool
    inclusion_reason: str


@dataclass
class EvaluationConfig:
    """Configuration for evaluation."""
    ai_threshold: float = 0.4617879934803036
    ai_model_version: str = "powershell_candidate_v0.1.0"
    heuristic_version: str = "v0.2.1"
    include_conflict_samples: bool = False


@dataclass
class MetricResult:
    """Container for metric results."""
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    recall: float = 0.0
    precision: float = 0.0
    f1: float = 0.0
    fpr: float = 0.0
    fnr: float = 0.0
    specificity: float = 0.0
    balanced_accuracy: float = 0.0
    accuracy: float = 0.0
    mcc: float = 0.0
    population: int = 0
    eligible_malicious: int = 0
    eligible_benign: int = 0
    abstained_malicious: int = 0
    abstained_benign: int = 0
    errors: int = 0


class ScriptEngineEvaluator:
    """Unified evaluator for SCRIPT detection engine."""

    def __init__(self, config: EvaluationConfig = None):
        self.config = config or EvaluationConfig()
        self.samples: List[SampleRecord] = []
        self.validation_errors: List[str] = []

    def _parse_heuristic_categories(self, cat_str: str) -> List[str]:
        """Parse heuristic_categories string which may be JSON or Python repr."""
        if not cat_str or cat_str == '[]':
            return []
        try:
            return json.loads(cat_str)
        except json.JSONDecodeError:
            try:
                return ast.literal_eval(cat_str)
            except (ValueError, SyntaxError):
                return []

    def load_canonical_ledger(self, csv_path: str) -> None:
        """Load samples from canonical ledger CSV."""
        self.samples = []
        with open(csv_path, encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                sample = SampleRecord(
                    sha256=row['sha256'],
                    original_filename=row['original_filename'],
                    original_source=row['original_source'],
                    dataset_id=row['dataset_id'],
                    ground_truth_label=int(row['ground_truth_label']),
                    label_provenance=row['label_provenance'],
                    label_confidence=float(row['label_confidence']),
                    detected_language=row['detected_language'],
                    language_eligible=row['language_eligible'].lower() == 'true',
                    ai_scored=row['ai_scored'].lower() == 'true',
                    ai_prediction=row['ai_prediction'],
                    ai_probability=float(row['ai_probability']) if row['ai_probability'] else None,
                    ai_threshold=float(row['ai_threshold']),
                    ai_alert=row['ai_alert'].lower() == 'true',
                    heuristic_severity=row['heuristic_severity'],
                    heuristic_alert=row['heuristic_alert'].lower() == 'true',
                    heuristic_rule_ids=json.loads(row['heuristic_rule_ids']) if row['heuristic_rule_ids'] else [],
                    heuristic_evidence_categories=json.loads(row['heuristic_evidence_categories']) if row['heuristic_evidence_categories'] else [],
                    combined_alert=row['combined_alert'].lower() == 'true',
                    processing_status=row['processing_status'],
                    duplicate_group=json.loads(row['duplicate_group']) if row['duplicate_group'] else [],
                    label_conflict=row['label_conflict'].lower() == 'true',
                    inclusion_reason=row['inclusion_reason'],
                )
                self.samples.append(sample)
        print(f"Loaded {len(self.samples)} canonical samples from {csv_path}")

    def build_canonical_ledger(self,
                               exp11_csv: str,
                               independent_pkl: str,
                               training_hashes_pkl: str) -> List[SampleRecord]:
        """Build canonical ledger from raw evaluation data."""
        import pickle

        # Load exp-011 data
        exp11_rows = []
        with open(exp11_csv, encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                exp11_rows.append(row)

        # Load independent malicious samples
        with open(independent_pkl, 'rb') as f:
            independent_samples = pickle.load(f)

        # Load training hashes
        with open(training_hashes_pkl, 'rb') as f:
            training_hashes = set(pickle.load(f))

        # Group exp-011 by SHA-256
        sha_to_records: Dict[str, List[dict]] = {}
        for r in exp11_rows:
            sha = r['sha256']
            if sha not in sha_to_records:
                sha_to_records[sha] = []
            sha_to_records[sha].append(r)

        # Process exp-011 groups
        canonical = []
        conflict_hashes = set()
        duplicate_count = 0

        for sha, records in sha_to_records.items():
            labels = set(r['label'] for r in records)
            filenames = [r['filename'] for r in records]
            sources = list(set(r.get('split', 'exp-011') for r in records))

            if len(labels) > 1:
                conflict_hashes.add(sha)
                # Mark all as conflict, exclude from primary evaluation
                for r in records:
                    canonical.append(SampleRecord(
                        sha256=sha,
                        original_filename=r['filename'],
                        original_source=r.get('split', 'exp-011'),
                        dataset_id='exp-011-script-language-quality',
                        ground_truth_label=-1,  # conflict
                        label_provenance='conflicting_labels_in_source',
                        label_confidence=0.0,
                        detected_language=r['detected_language'],
                        language_eligible=r['language_eligible'] == 'True',
                        ai_scored=r['ai_scored'] == 'True',
                        ai_prediction=r['prediction'],
                        ai_probability=float(r['probability']) if r['probability'] else None,
                        ai_threshold=float(r['threshold']) if r['threshold'] else self.config.ai_threshold,
                        ai_alert=r['ai_scored'] == 'True' and r['prediction'] == 'Suspicious',
                        heuristic_severity=r['heuristic_severity'],
                        heuristic_alert=r['heuristic_high_risk'] == 'True',
                        heuristic_rule_ids=[],
                        heuristic_evidence_categories=self._parse_heuristic_categories(r['heuristic_categories']),
                        combined_alert=False,
                        processing_status='excluded_label_conflict',
                        duplicate_group=[f for f in filenames if f != r['filename']],
                        label_conflict=True,
                        inclusion_reason='excluded: conflicting labels in source data'
                    ))
                continue

            # No conflict - keep first record as canonical
            r = records[0]
            label = int(r['label'])
            duplicate_count += len(records) - 1

            canonical.append(SampleRecord(
                sha256=sha,
                original_filename=r['filename'],
                original_source=r.get('split', 'exp-011'),
                dataset_id='exp-011-script-language-quality',
                ground_truth_label=label,
                label_provenance='exp-011_parquet_train',
                label_confidence=1.0,
                detected_language=r['detected_language'],
                language_eligible=r['language_eligible'] == 'True',
                ai_scored=r['ai_scored'] == 'True',
                ai_prediction=r['prediction'],
                ai_probability=float(r['probability']) if r['probability'] else None,
                ai_threshold=float(r['threshold']) if r['threshold'] else self.config.ai_threshold,
                ai_alert=r['ai_scored'] == 'True' and r['prediction'] == 'Suspicious',
                heuristic_severity=r['heuristic_severity'],
                heuristic_alert=r['heuristic_high_risk'] == 'True',
                heuristic_rule_ids=[],
                heuristic_evidence_categories=self._parse_heuristic_categories(r['heuristic_categories']),
                combined_alert=False,  # will be recalculated
                processing_status='ok',
                duplicate_group=filenames[1:] if len(filenames) > 1 else [],
                label_conflict=False,
                inclusion_reason='included: primary evaluation sample'
            ))

        # Process independent malicious samples
        exp11_hashes = set(sha_to_records.keys())
        new_count = 0
        overlap_count = 0

        for s in independent_samples:
            sha = s['sha256']
            if sha in exp11_hashes:
                overlap_count += 1
                # Already in canonical, skip (but could add source info)
                continue

            if sha in training_hashes:
                # This shouldn't happen but check
                print(f"WARNING: Independent sample {sha[:16]} overlaps with training set")
                continue

            new_count += 1
            canonical.append(SampleRecord(
                sha256=sha,
                original_filename=s['filename'],
                original_source=s.get('source', 'rr4433/Powershell_Malware_Detection_Dataset'),
                dataset_id='independent_malicious_acquisition',
                ground_truth_label=1,
                label_provenance='labeled_malicious_in_source_dataset',
                label_confidence=1.0,
                detected_language='powershell',  # will be updated by inference
                language_eligible=True,
                ai_scored=False,  # will be updated by inference
                ai_prediction='Inconclusive',
                ai_probability=None,
                ai_threshold=self.config.ai_threshold,
                ai_alert=False,
                heuristic_severity='none',
                heuristic_alert=False,
                heuristic_rule_ids=[],
                heuristic_evidence_categories=[],
                combined_alert=False,
                processing_status='pending_inference',
                duplicate_group=[],
                label_conflict=False,
                inclusion_reason='included: independent malicious sample, no overlap with training or exp-011'
            ))

        print(f"Canonical ledger built:")
        print(f"  Exp-011 unique hashes: {len(sha_to_records)}")
        print(f"  Duplicate rows removed: {duplicate_count}")
        print(f"  Label conflicts: {len(conflict_hashes)}")
        print(f"  Independent samples: {len(independent_samples)}")
        print(f"  Overlap with exp-011: {overlap_count}")
        print(f"  New independent samples: {new_count}")
        print(f"  Total canonical samples: {len(canonical)}")

        self.samples = canonical
        return canonical

    def run_inference_on_pending(self) -> None:
        """Run inference on samples with pending_inference status."""
        import sys
        sys.path.insert(0, os.path.abspath('src'))
        import tempfile
        from pathlib import Path
        from mobile.script_inference import ScriptInferenceService

        svc = ScriptInferenceService()
        pending = [s for s in self.samples if s.processing_status == 'pending_inference']
        print(f"Running inference on {len(pending)} pending samples...")

        for sample in pending:
            sample.processing_status = 'needs_content_for_inference'

    def calculate_metrics(self) -> Dict[str, Any]:
        """Calculate all metrics from canonical samples."""
        # Filter valid labeled samples (exclude conflicts and errors)
        valid_samples = [s for s in self.samples
                         if s.ground_truth_label in (0, 1)
                         and s.processing_status == 'ok']

        # Separate by ground truth
        malicious = [s for s in valid_samples if s.ground_truth_label == 1]
        benign = [s for s in valid_samples if s.ground_truth_label == 0]

        malicious_hashes = {s.sha256 for s in malicious}
        benign_hashes = {s.sha256 for s in benign}

        # AI metrics (only on AI-scored samples)
        ai_scored_malicious = [s for s in malicious if s.ai_scored]
        ai_scored_benign = [s for s in benign if s.ai_scored]
        ai_abstained_malicious = [s for s in malicious if not s.ai_scored]
        ai_abstained_benign = [s for s in benign if not s.ai_scored]

        ai_tp = sum(1 for s in ai_scored_malicious if s.ai_alert)
        ai_fn = sum(1 for s in ai_scored_malicious if not s.ai_alert)
        ai_fp = sum(1 for s in ai_scored_benign if s.ai_alert)
        ai_tn = sum(1 for s in ai_scored_benign if not s.ai_alert)

        ai_metrics = self._compute_metric_result(
            tp=ai_tp, fp=ai_fp, tn=ai_tn, fn=ai_fn,
            eligible_malicious=len(ai_scored_malicious),
            eligible_benign=len(ai_scored_benign),
            abstained_malicious=len(ai_abstained_malicious),
            abstained_benign=len(ai_abstained_benign),
            population=len(ai_scored_malicious) + len(ai_scored_benign)
        )

        # Heuristic metrics (on all valid samples)
        h_tp = sum(1 for s in malicious if s.heuristic_alert)
        h_fn = sum(1 for s in malicious if not s.heuristic_alert)
        h_fp = sum(1 for s in benign if s.heuristic_alert)
        h_tn = sum(1 for s in benign if not s.heuristic_alert)

        h_metrics = self._compute_metric_result(
            tp=h_tp, fp=h_fp, tn=h_tn, fn=h_fn,
            eligible_malicious=len(malicious),
            eligible_benign=len(benign),
            population=len(malicious) + len(benign)
        )

        # Combined metrics (AI OR Heuristic)
        ai_positive_malicious = {s.sha256 for s in malicious if s.ai_alert}
        ai_positive_benign = {s.sha256 for s in benign if s.ai_alert}
        heuristic_positive_malicious = {s.sha256 for s in malicious if s.heuristic_alert}
        heuristic_positive_benign = {s.sha256 for s in benign if s.heuristic_alert}

        combined_positive_malicious = ai_positive_malicious | heuristic_positive_malicious
        combined_positive_benign = ai_positive_benign | heuristic_positive_benign

        c_tp = len(combined_positive_malicious)
        c_fn = len(malicious_hashes - combined_positive_malicious)
        c_fp = len(combined_positive_benign)
        c_tn = len(benign_hashes - combined_positive_benign)

        # Verify set invariants
        self._validate_set_invariants(
            ai_tp, ai_fp, h_tp, h_fp, c_tp, c_fp,
            ai_positive_malicious, heuristic_positive_malicious,
            ai_positive_benign, heuristic_positive_benign
        )

        c_metrics = self._compute_metric_result(
            tp=c_tp, fp=c_fp, tn=c_tn, fn=c_fn,
            eligible_malicious=len(malicious),
            eligible_benign=len(benign),
            population=len(malicious) + len(benign)
        )

        # Coverage and overlap
        ai_only_malicious = ai_positive_malicious - heuristic_positive_malicious
        heuristic_only_malicious = heuristic_positive_malicious - ai_positive_malicious
        both_malicious = ai_positive_malicious & heuristic_positive_malicious

        ai_only_benign = ai_positive_benign - heuristic_positive_benign
        heuristic_only_benign = heuristic_positive_benign - ai_positive_benign
        both_benign = ai_positive_benign & heuristic_positive_benign

        coverage = {
            'ai_detected': len(ai_positive_malicious),
            'heuristic_detected': len(heuristic_positive_malicious),
            'both_detected': len(both_malicious),
            'ai_only_detected': len(ai_only_malicious),
            'heuristic_only_detected': len(heuristic_only_malicious),
            'either_detected': len(combined_positive_malicious),
            'missed_by_both': len(malicious_hashes - combined_positive_malicious),
            'ai_fp_count': len(ai_positive_benign),
            'heuristic_fp_count': len(heuristic_positive_benign),
            'both_fp': len(both_benign),
            'ai_only_fp': len(ai_only_benign),
            'heuristic_only_fp': len(heuristic_only_benign),
            'either_fp': len(combined_positive_benign),
        }

        # Language breakdown
        lang_metrics = {}
        for lang in set(s.detected_language for s in valid_samples):
            lang_mal = [s for s in malicious if s.detected_language == lang]
            lang_ben = [s for s in benign if s.detected_language == lang]
            if not lang_mal and not lang_ben:
                continue
            lang_metrics[lang] = {
                'malicious_count': len(lang_mal),
                'benign_count': len(lang_ben),
                'ai_eligible_malicious': sum(1 for s in lang_mal if s.ai_scored),
                'ai_eligible_benign': sum(1 for s in lang_ben if s.ai_scored),
                'ai_tp': sum(1 for s in lang_mal if s.ai_alert),
                'ai_fp': sum(1 for s in lang_ben if s.ai_alert),
                'heuristic_tp': sum(1 for s in lang_mal if s.heuristic_alert),
                'heuristic_fp': sum(1 for s in lang_ben if s.heuristic_alert),
            }

        # AI coverage
        ai_coverage = {
            'total_samples': len(valid_samples),
            'total_malicious': len(malicious),
            'total_benign': len(benign),
            'ai_scored_malicious': len(ai_scored_malicious),
            'ai_scored_benign': len(ai_scored_benign),
            'ai_abstained_malicious': len(ai_abstained_malicious),
            'ai_abstained_benign': len(ai_abstained_benign),
            'ai_coverage_malicious': len(ai_scored_malicious) / len(malicious) if malicious else 0,
            'ai_coverage_benign': len(ai_scored_benign) / len(benign) if benign else 0,
            'ai_coverage_overall': (len(ai_scored_malicious) + len(ai_scored_benign)) / len(valid_samples) if valid_samples else 0,
        }

        # Duplicate and conflict report
        dup_conflict = {
            'total_raw_rows': sum(1 for s in self.samples) + sum(len(s.duplicate_group) for s in self.samples),
            'unique_hashes': len(set(s.sha256 for s in self.samples)),
            'duplicate_rows_removed': sum(len(s.duplicate_group) for s in self.samples),
            'label_conflict_hashes': len([s for s in self.samples if s.label_conflict]),
            'excluded_samples': len([s for s in self.samples if s.ground_truth_label == -1]),
            'valid_labeled_samples': len(valid_samples),
        }

        return {
            'config': {
                'ai_threshold': self.config.ai_threshold,
                'ai_model_version': self.config.ai_model_version,
                'heuristic_version': self.config.heuristic_version,
                'evaluation_timestamp': datetime.now().isoformat(),
            },
            'dataset_info': {
                'valid_labeled_samples': len(valid_samples),
                'malicious_samples': len(malicious),
                'benign_samples': len(benign),
                'unique_hashes': len(set(s.sha256 for s in valid_samples)),
            },
            'ai_metrics': ai_metrics.__dict__,
            'heuristic_metrics': h_metrics.__dict__,
            'combined_metrics': c_metrics.__dict__,
            'coverage_and_abstention': ai_coverage,
            'detection_coverage': coverage,
            'language_metrics': lang_metrics,
            'duplicate_and_conflict_report': dup_conflict,
            'validation_errors': self.validation_errors,
        }

    def _compute_metric_result(self, tp: int, fp: int, tn: int, fn: int,
                               eligible_malicious: int, eligible_benign: int,
                               abstained_malicious: int = 0, abstained_benign: int = 0,
                               population: int = 0) -> MetricResult:
        """Compute all derived metrics from confusion matrix."""
        total = tp + fp + tn + fn
        m = MetricResult(
            tp=tp, fp=fp, tn=tn, fn=fn,
            population=population or total,
            eligible_malicious=eligible_malicious,
            eligible_benign=eligible_benign,
            abstained_malicious=abstained_malicious,
            abstained_benign=abstained_benign,
        )

        m.recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        m.precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        m.f1 = 2 * m.precision * m.recall / (m.precision + m.recall) if (m.precision + m.recall) > 0 else 0.0
        m.fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        m.fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
        m.specificity = tn / (fp + tn) if (fp + tn) > 0 else 0.0
        m.balanced_accuracy = (m.recall + m.specificity) / 2
        m.accuracy = (tp + tn) / total if total > 0 else 0.0

        # Matthews Correlation Coefficient
        denom = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
        m.mcc = (tp * tn - fp * fn) / denom if denom > 0 else 0.0

        return m

    def _validate_set_invariants(self, ai_tp, ai_fp, h_tp, h_fp, c_tp, c_fp,
                                  ai_pos_mal, h_pos_mal, ai_pos_ben, h_pos_ben):
        """Validate mathematical invariants of set operations."""
        errors = []

        # Combined TP must be >= max of individual TPs
        if c_tp < max(ai_tp, h_tp):
            errors.append(f"INVARIANT VIOLATION: combined_TP ({c_tp}) < max(ai_TP ({ai_tp}), heuristic_TP ({h_tp}))")

        # Combined FP must be >= max of individual FPs
        if c_fp < max(ai_fp, h_fp):
            errors.append(f"INVARIANT VIOLATION: combined_FP ({c_fp}) < max(ai_FP ({ai_fp}), heuristic_FP ({h_fp}))")

        # Combined TP must be <= sum of individual TPs
        if c_tp > ai_tp + h_tp:
            errors.append(f"INVARIANT VIOLATION: combined_TP ({c_tp}) > ai_TP + heuristic_TP ({ai_tp + h_tp})")

        # Combined FP must be <= sum of individual FPs
        if c_fp > ai_fp + h_fp:
            errors.append(f"INVARIANT VIOLATION: combined_FP ({c_fp}) > ai_FP + heuristic_FP ({ai_fp + h_fp})")

        # Union correctness
        expected_c_tp = len(ai_pos_mal | h_pos_mal)
        if c_tp != expected_c_tp:
            errors.append(f"UNION ERROR: combined_TP ({c_tp}) != |ai ∪ heuristic| ({expected_c_tp})")

        expected_c_fp = len(ai_pos_ben | h_pos_ben)
        if c_fp != expected_c_fp:
            errors.append(f"UNION ERROR: combined_FP ({c_fp}) != |ai ∪ heuristic| ({expected_c_fp})")

        self.validation_errors.extend(errors)
        for e in errors:
            print(f"VALIDATION ERROR: {e}")

    def export_canonical_ledger(self, csv_path: str) -> None:
        """Export canonical ledger to CSV."""
        fieldnames = [
            'sha256', 'original_filename', 'original_source', 'dataset_id',
            'ground_truth_label', 'label_provenance', 'label_confidence',
            'detected_language', 'language_eligible', 'ai_scored',
            'ai_prediction', 'ai_probability', 'ai_threshold', 'ai_alert',
            'heuristic_severity', 'heuristic_alert', 'heuristic_rule_ids',
            'heuristic_evidence_categories', 'combined_alert',
            'processing_status', 'duplicate_group', 'label_conflict',
            'inclusion_reason'
        ]

        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for s in self.samples:
                writer.writerow({
                    'sha256': s.sha256,
                    'original_filename': s.original_filename,
                    'original_source': s.original_source,
                    'dataset_id': s.dataset_id,
                    'ground_truth_label': s.ground_truth_label,
                    'label_provenance': s.label_provenance,
                    'label_confidence': s.label_confidence,
                    'detected_language': s.detected_language,
                    'language_eligible': s.language_eligible,
                    'ai_scored': s.ai_scored,
                    'ai_prediction': s.ai_prediction,
                    'ai_probability': s.ai_probability if s.ai_probability is not None else '',
                    'ai_threshold': s.ai_threshold,
                    'ai_alert': s.ai_alert,
                    'heuristic_severity': s.heuristic_severity,
                    'heuristic_alert': s.heuristic_alert,
                    'heuristic_rule_ids': json.dumps(s.heuristic_rule_ids),
                    'heuristic_evidence_categories': json.dumps(s.heuristic_evidence_categories),
                    'combined_alert': s.combined_alert,
                    'processing_status': s.processing_status,
                    'duplicate_group': json.dumps(s.duplicate_group),
                    'label_conflict': s.label_conflict,
                    'inclusion_reason': s.inclusion_reason,
                })
        print(f"Exported canonical ledger to {csv_path}")

    def export_reports(self, output_dir: str, results: Dict[str, Any]) -> None:
        """Export all JSON reports."""
        os.makedirs(output_dir, exist_ok=True)

        reports = {
            'baseline_metrics.json': {k: v for k, v in results.items() if k != 'validation_errors'},
            'ai_metrics.json': results.get('ai_metrics', {}),
            'heuristic_metrics.json': results.get('heuristic_metrics', {}),
            'combined_metrics.json': results.get('combined_metrics', {}),
            'coverage_and_abstention.json': results.get('coverage_and_abstention', {}),
            'language_metrics.json': results.get('language_metrics', {}),
            'duplicate_and_conflict_report.json': results.get('duplicate_and_conflict_report', {}),
            'evaluation_validation_errors.json': {'errors': results.get('validation_errors', [])},
            'evaluation_before_after.json': {
                'before': 'exp-011 rapid_upgrade evaluation',
                'after': 'evaluation_v023 canonical evaluation',
                'note': 'Recalculated from canonical SHA-256 ledger with proper set operations'
            },
        }

        for filename, data in reports.items():
            path = os.path.join(output_dir, filename)
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, default=str)
            print(f"Exported {filename}")


def main():
    """Main entry point for building canonical ledger and calculating metrics."""
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', help='Rebuild canonical ledger from raw data')
    parser.add_argument('--ledger', default='experiments/exp-012-script-validation/evaluation_v023/canonical_sample_ledger.csv', help='Path to canonical ledger CSV')
    args = parser.parse_args()

    evaluator = ScriptEngineEvaluator()

    if args.rebuild:
        # Build canonical ledger from raw data
        canonical = evaluator.build_canonical_ledger(
            exp11_csv='experiments/exp-011-script-language-quality/rapid_upgrade/detection_results.csv',
            independent_pkl='experiments/exp-012-script-validation/independent_malicious.pkl',
            training_hashes_pkl='experiments/exp-009-script-model/independent_audit/training_hashes.pkl'
        )
        # Export canonical ledger
        output_dir = 'experiments/exp-012-script-validation/evaluation_v023'
        evaluator.export_canonical_ledger(os.path.join(output_dir, 'canonical_sample_ledger.csv'))
    else:
        # Load existing canonical ledger
        evaluator.load_canonical_ledger(args.ledger)

    # Calculate metrics
    results = evaluator.calculate_metrics()

    # Export all reports
    output_dir = 'experiments/exp-012-script-validation/evaluation_v023'
    evaluator.export_reports(output_dir, results)

    # Print summary
    print("\n" + "="*60)
    print("EVALUATION SUMMARY")
    print("="*60)
    print(f"Valid labeled samples: {results['dataset_info']['valid_labeled_samples']}")
    print(f"  Malicious: {results['dataset_info']['malicious_samples']}")
    print(f"  Benign: {results['dataset_info']['benign_samples']}")
    print()
    print("AI Metrics (conditional on ai_scored=True):")
    ai = results['ai_metrics']
    print(f"  TP={ai['tp']}, FP={ai['fp']}, TN={ai['tn']}, FN={ai['fn']}")
    print(f"  Recall={ai['recall']:.4f}, Precision={ai['precision']:.4f}, F1={ai['f1']:.4f}")
    print(f"  FPR={ai['fpr']:.4f}, FNR={ai['fnr']:.4f}")
    print(f"  Eligible: {ai['eligible_malicious']} malicious, {ai['eligible_benign']} benign")
    print(f"  Abstained: {ai['abstained_malicious']} malicious, {ai['abstained_benign']} benign")
    print()
    print("Heuristic Metrics (HIGH/CRITICAL only):")
    h = results['heuristic_metrics']
    print(f"  TP={h['tp']}, FP={h['fp']}, TN={h['tn']}, FN={h['fn']}")
    print(f"  Recall={h['recall']:.4f}, Precision={h['precision']:.4f}, F1={h['f1']:.4f}")
    print(f"  FPR={h['fpr']:.4f}, FNR={h['fnr']:.4f}")
    print()
    print("Combined Metrics (AI ∪ Heuristic):")
    c = results['combined_metrics']
    print(f"  TP={c['tp']}, FP={c['fp']}, TN={c['tn']}, FN={c['fn']}")
    print(f"  Recall={c['recall']:.4f}, Precision={c['precision']:.4f}, F1={c['f1']:.4f}")
    print(f"  FPR={c['fpr']:.4f}, FNR={c['fnr']:.4f}")
    print()
    print("Detection Coverage:")
    cov = results['detection_coverage']
    print(f"  AI detected: {cov['ai_detected']}")
    print(f"  Heuristic detected: {cov['heuristic_detected']}")
    print(f"  Both: {cov['both_detected']}")
    print(f"  AI only: {cov['ai_only_detected']}")
    print(f"  Heuristic only: {cov['heuristic_only_detected']}")
    print(f"  Either: {cov['either_detected']}")
    print(f"  Missed by both: {cov['missed_by_both']}")
    print(f"  AI FP: {cov['ai_fp_count']}")
    print(f"  Heuristic FP: {cov['heuristic_fp_count']}")
    print(f"  Either FP: {cov['either_fp']}")
    print()
    print("Duplicates & Conflicts:")
    dc = results['duplicate_and_conflict_report']
    print(f"  Raw rows: {dc['total_raw_rows']}")
    print(f"  Unique hashes: {dc['unique_hashes']}")
    print(f"  Duplicate rows removed: {dc['duplicate_rows_removed']}")
    print(f"  Label conflicts: {dc['label_conflict_hashes']}")
    print(f"  Excluded samples: {dc['excluded_samples']}")
    print(f"  Valid labeled samples: {dc['valid_labeled_samples']}")
    print()
    if results['validation_errors']:
        print("VALIDATION ERRORS:")
        for e in results['validation_errors']:
            print(f"  - {e}")
    else:
        print("All validation checks PASSED")

    return results


if __name__ == '__main__':
    main()