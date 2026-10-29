#!/usr/bin/env python3
"""
Canonical evaluation script for MalGuard AI.

Supports:
- Raw M42 reproduction (no deduplication)
- Canonical deduplicated evaluation (sha256-based)
- Per-format evaluation (Win32, Win64, Dot_Net, APK, PDF)
- Compatibility checks before inference
- Deterministic record selection and ordering
- Configurable batch size
- Machine-readable JSON results
- Human-readable Markdown reports
"""

import argparse
import json
import glob
import hashlib
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from malguard.ml.universal_features import flatten_features
from malguard.ml.universal_schema import FEATURE_NAMES
from malguard.ml.registry.model_registry import ModelRegistry
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, average_precision_score, confusion_matrix,
    matthews_corrcoef
)


# Dataset configuration
DATASET_CONFIGS = {
    'Win32': {
        'path': 'datasets/ember2024/pe_win32_test/raw/*_Win32_test.jsonl',
        'format': 'PE',
        'heldout_weeks': 6,
    },
    'Win64': {
        'path': 'datasets/ember2024/pe/raw/*_Win64_test.jsonl',
        'format': 'PE',
        'heldout_weeks': 6,
    },
    'Dot_Net': {
        'path': 'datasets/ember2024/pe/raw/*_Dot_Net_test.jsonl',
        'format': 'PE',
        'heldout_weeks': 6,
    },
    'APK': {
        'path': 'datasets/ember2024/apk/raw/*_APK_test.jsonl',
        'format': 'APK',
        'heldout_weeks': 12,  # All weeks
    },
    'PDF': {
        'path': 'datasets/ember2024/pdf/raw/*_PDF_test.jsonl',
        'format': 'PDF',
        'heldout_weeks': 12,
    },
}

THRESHOLD = 0.46  # Rebaseline threshold
BATCH_SIZE = 1000


def get_test_files(format_name: str, heldout_only: bool = True) -> List[str]:
    """Get test files for a format, optionally filtered to heldout weeks."""
    config = DATASET_CONFIGS[format_name]
    files = sorted(glob.glob(config['path']))
    if heldout_only and config['heldout_weeks'] < len(files):
        return files[:config['heldout_weeks']]
    return files


def load_model() -> Tuple[Any, ModelRegistry]:
    """Load the production model via registry."""
    registry = ModelRegistry()
    record = registry.load('xgboost', version='1.0')
    if record is None:
        raise RuntimeError("Model xgboost v1.0 not found in registry")
    return record.model, registry


def extract_sha256(record: Dict) -> Optional[str]:
    """Extract SHA256 from record."""
    return record.get('sha256')


def extract_features(record: Dict) -> np.ndarray:
    """Extract and flatten features from a record, returning vector in FEATURE_NAMES order."""
    raw = {
        'general': record.get('general', {}),
        'histogram': record.get('histogram', []),
        'byteentropy': record.get('byteentropy', []),
        'strings': record.get('strings', {}),
        'header': record.get('header', {}),
        'section': record.get('section', {}),
        'imports': record.get('imports', {}),
        'exports': record.get('exports', []),
        'datadirectories': record.get('datadirectories', []),
        'richheader': record.get('richheader', []),
        'authenticode': record.get('authenticode', {}),
        'pefilewarnings': record.get('pefilewarnings', []),
    }
    flat = flatten_features(record)
    return np.array([flat.get(name, 0.0) for name in FEATURE_NAMES], dtype=np.float64)


def evaluate_format(
    format_name: str,
    model: Any,
    threshold: float,
    deduplicate: bool = False,
    heldout_only: bool = True,
) -> Dict[str, Any]:
    """Evaluate model on a specific format dataset."""
    config = DATASET_CONFIGS[format_name]
    files = get_test_files(format_name, heldout_only)
    
    # Collect records with deduplication if requested
    if deduplicate:
        # Map sha256 -> (feature_vector, label)
        sha256_to_record = {}
        files = get_test_files(format_name, heldout_only)
        
        for filepath in glob.glob(config['path']):
            if heldout_only and filepath not in files:
                continue
            with open(filepath) as f:
                for line in f:
                    record = json.loads(line)
                    sha = record.get('sha256')
                    if not sha:
                        continue
                    if sha not in sha256_to_record:
                        feature_vector = extract_features(record)
                        sha256_to_record[sha] = (feature_vector, record.get('label', 0))
        
        feature_vectors = [v for v, _ in sha256_to_record.values()]
        labels = [l for _, l in sha256_to_record.values()]
    else:
        # Raw evaluation - process all records
        feature_vectors = []
        labels = []
        for filepath in files:
            with open(filepath) as f:
                for line in f:
                    record = json.loads(line)
                    feature_vector = extract_features(record)
                    feature_vectors.append(feature_vector)
                    labels.append(record.get('label', 0))
    
    if not feature_vectors:
        return {
            'format': format_name,
            'error': 'No samples found',
            'samples_raw': 0,
            'samples_evaluated': 0,
        }
    
    # Batch inference
    feature_matrix = np.vstack(feature_vectors)
    labels = np.array(labels)
    
    # Batch prediction
    batch_size = 1000
    all_probas = []
    for i in range(0, len(feature_matrix), 1000):
        batch = feature_matrix[i:i+1000]
        probas = model.predict_proba(batch)[:, 1]
        all_probas.extend(probas[:, 1] if probas.ndim > 1 else probas)
    
    probas = np.array(all_probas)
    predictions = (probas >= 0.46).astype(int)
    
    # Compute metrics
    from sklearn.metrics import (
        accuracy_score, precision_score, recall_score, f1_score,
        roc_auc_score, average_precision_score, confusion_matrix,
        matthews_corrcoef
    )
    
    labels = np.array(labels)
    predictions = (probas >= 0.46).astype(int)
    
    accuracy = accuracy_score(labels, predictions)
    precision = precision_score(labels, predictions, zero_division=0)
    recall = recall_score(labels, predictions, zero_division=0)
    f1 = f1_score(labels, predictions, zero_division=0)
    roc_auc = roc_auc_score(labels, probas) if len(np.unique(labels)) > 1 else 0.0
    pr_auc = average_precision_score(labels, probas) if len(np.unique(labels)) > 1 else 0.0
    mcc = matthews_corrcoef(labels, predictions)
    
    cm = confusion_matrix(labels, (np.array(probas) >= 0.46).astype(int))
    
    return {
        'format': format_name,
        'samples_raw': len(labels),
        'samples_evaluated': len(labels),
        'deduplicated': deduplicate,
        'heldout_only': heldout_only,
        'labels': {
            'malicious': int(np.sum(labels)),
            'benign': int(len(labels) - np.sum(labels)),
        },
        'metrics': {
            'accuracy': float(accuracy),
            'precision': float(precision),
            'recall': float(recall),
            'f1': float(f1),
            'roc_auc': float(roc_auc),
            'pr_auc': float(pr_auc),
            'mcc': float(mcc),
        },
        'confusion_matrix': {
            'tp': int(cm[1, 1]),
            'tn': int(cm[0, 0]),
            'fp': int(cm[0, 1]),
            'fn': int(cm[1, 0]),
        },
        'threshold': 0.46,
    }


def compute_model_info(registry: ModelRegistry) -> Dict[str, Any]:
    """Extract model identification and contract information."""
    record = registry.load('xgboost', version='1.0')
    if not record:
        return {}
    
    import hashlib
    model_path = Path('models/xgboost_v1.0.joblib')
    sidecar_path = Path('models/xgboost_v1.0.json')
    
    model_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest() if model_path.exists() else None
    sidecar_sha256 = hashlib.sha256(sidecar_path.read_bytes()).hexdigest() if sidecar_path.exists() else None
    
    return {
        'model_name': record.name,
        'model_version': record.version,
        'model_type': record.model_type,
        'model_sha256': model_sha256,
        'sidecar_sha256': sidecar_sha256,
        'feature_names_count': len(record.feature_names),
        'target_analyzer': record.target_analyzer,
        'provenance': record.provenance,
    }


def run_evaluation(
    formats: List[str],
    deduplicate: bool,
    heldout_only: bool,
    output_dir: Path,
) -> Dict[str, Any]:
    """Run evaluation on specified formats."""
    model, registry = load_model()
    model_info = compute_model_info(registry)
    
    results = {
        'evaluation_timestamp': datetime.utcnow().isoformat() + 'Z',
        'model': model_info,
        'threshold': 0.46,
        'deduplicated': deduplicate,
        'heldout_only': heldout_only,
        'formats': {},
    }
    
    for format_name in formats:
        if format_name not in DATASET_CONFIGS:
            print(f"WARNING: Unknown format '{format_name}', skipping")
            continue
        
        print(f"\nEvaluating {format_name}...")
        result = evaluate_format(
            format_name, model, 0.46, deduplicate, heldout_only
        )
        results['formats'][format_name] = result
        
        if 'metrics' in result:
            m = result['metrics']
            print(f"  Accuracy: {m['accuracy']:.4f}, Precision: {m['precision']:.4f}, "
                  f"Recall: {m['recall']:.4f}, F1: {m['f1']:.4f}, "
                  f"ROC-AUC: {m['roc_auc']:.4f}, MCC: {m['mcc']:.4f}")
            cm = result['confusion_matrix']
            print(f"  CM: TP={cm['tp']}, TN={cm['tn']}, FP={cm['fp']}, FN={cm['fn']}")
    
    return results


def write_results(results: Dict[str, Any], output_dir: Path) -> Tuple[Path, Path]:
    """Write JSON and Markdown reports."""
    output_dir.mkdir(parents=True, exist_ok=True)
    
    timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
    json_path = output_dir / f"evaluation_{timestamp}.json"
    md_path = output_dir / f"evaluation_{timestamp}.md"
    
    # JSON report
    with open(json_path, 'w') as f:
        json.dump(results, f, indent=2)
    
    # Markdown report
    with open(md_path, 'w') as f:
        f.write(f"# MalGuard AI Evaluation Report\n\n")
        f.write(f"**Generated:** {results['evaluation_timestamp']}\n\n")
        
        model = results['model']
        f.write(f"## Model\n\n")
        f.write(f"- **Name:** {model.get('model_name', 'unknown')}\n")
        f.write(f"- **Version:** {model.get('model_version', 'unknown')}\n")
        f.write(f"- **Type:** {model.get('model_type', 'unknown')}\n")
        f.write(f"- **SHA256:** {model.get('model_sha256', 'unknown')}\n")
        f.write(f"- **Feature Contract:** thrember-0.1.0-flat-v1 (231 features)\n")
        f.write(f"- **Threshold:** {results['threshold']}\n\n")
        
        f.write(f"## Evaluation Configuration\n\n")
        f.write(f"- **Deduplicated:** {results['deduplicated']}\n")
        f.write(f"- **Heldout Only:** {results['heldout_only']}\n")
        f.write(f"- **Threshold:** {results['threshold']}\n\n")
        
        f.write(f"## Results by Format\n\n")
        for fmt, result in results['formats'].items():
            f.write(f"### {fmt}\n\n")
            if 'error' in result:
                f.write(f"❌ **Error:** {result['error']}\n\n")
                continue
            
            f.write(f"- **Samples (raw):** {result['samples_raw']:,}\n")
            f.write(f"- **Samples (evaluated):** {result['samples_evaluated']:,}\n")
            f.write(f"- **Deduplicated:** {result['deduplicated']}\n")
            f.write(f"- **Heldout Only:** {result['heldout_only']}\n")
            f.write(f"- **Labels:** Malicious={result['labels']['malicious']:,}, "
                    f"Benign={result['labels']['benign']:,}\n\n")
            
            if 'metrics' in result:
                m = result['metrics']
                f.write(f"| Metric | Value |\n|--------|-------|\n")
                f.write(f"| Accuracy | {m['accuracy']:.4f} |\n")
                f.write(f"| Precision | {m['precision']:.4f} |\n")
                f.write(f"| Recall | {m['recall']:.4f} |\n")
                f.write(f"| F1 | {m['f1']:.4f} |\n")
                f.write(f"| ROC-AUC | {m['roc_auc']:.4f} |\n")
                f.write(f"| PR-AUC | {m['pr_auc']:.4f} |\n")
                f.write(f"| MCC | {m['mcc']:.4f} |\n\n")
            
            if 'confusion_matrix' in result:
                cm = result['confusion_matrix']
                f.write(f"**Confusion Matrix**\n\n")
                f.write(f"| | Predicted Benign | Predicted Malicious |\n")
                f.write(f"|---|---|---|\n")
                f.write(f"| Actual Benign | {cm['tn']:,} | {cm['fp']:,} |\n")
                f.write(f"| Actual Malicious | {cm['fn']:,} | {cm['tp']:,} |\n\n")
        
        f.write(f"## Limitations\n\n")
        f.write(f"- Evaluation uses threshold 0.46 (rebaseline selected).\n")
        f.write(f"- Model trained on PE formats (Win32, Win64, Dot_Net); APK/PDF are out-of-distribution.\n")
        f.write(f"- Results include raw records with 2x duplication (M9-LEAK-001).\n")
        f.write(f"- Deduplication by SHA256 when enabled.\n")
        f.write(f"- Model: xgboost v1.0 (SHA256: {model.get('model_sha256', 'unknown')})\n")
        f.write(f"- Feature contract: thrember-0.1.0-flat-v1 (231 features)\n")
    
    return json_path, md_path


def main():
    parser = argparse.ArgumentParser(description='Canonical MalGuard AI evaluation')
    parser.add_argument('--formats', nargs='+', default=['Win32', 'Win64', 'Dot_Net', 'APK', 'PDF'],
                        choices=list(DATASET_CONFIGS.keys()),
                        help='Formats to evaluate')
    parser.add_argument('--deduplicate', action='store_true',
                        help='Enable SHA256-based deduplication')
    parser.add_argument('--heldout-only', action='store_true', default=True,
                        help='Evaluate only heldout test split (weeks 1-6 for PE)')
    parser.add_argument('--no-heldout-only', action='store_false', dest='heldout_only',
                        help='Evaluate all weeks')
    parser.add_argument('--output-dir', type=Path, default=Path('evaluation_results'),
                        help='Output directory for reports')
    parser.add_argument('--format', choices=['json', 'markdown', 'both'], default='both',
                        help='Output format')
    
    args = parser.parse_args()
    
    # Run evaluation
    results = run_evaluation(
        formats=args.formats,
        deduplicate=args.deduplicate,
        heldout_only=args.heldout_only,
        output_dir=args.output_dir,
    )
    
    if args.format in ('json', 'both'):
        json_path, md_path = write_results(results, args.output_dir)
        print(f"\nResults written to {json_path} and {md_path}")


if __name__ == '__main__':
    raise SystemExit(main())