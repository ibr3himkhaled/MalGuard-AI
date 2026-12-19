"""APK and script inference must stay independently importable.

``malguard.mobile`` used to re-export both stacks eagerly, so importing the
script service also imported xgboost/androguard through the package
initializer. These tests run in fresh interpreters so a cached module in the
test process cannot hide the coupling.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _run(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=180,
    )


def test_script_inference_does_not_import_apk_stack() -> None:
    code = """
import sys

class Block:
    def find_spec(self, fullname, path=None, target=None):
        root = fullname.split('.')[0]
        if root == 'xgboost' or fullname == 'malguard.mobile.apk_inference':
            raise ImportError('blocked: ' + fullname)
        return None

sys.meta_path.insert(0, Block())
from malguard.mobile.script_inference import ScriptInferenceService
assert 'malguard.mobile.apk_inference' not in sys.modules
assert 'xgboost' not in sys.modules
print('script-ok')
"""
    result = _run(code)
    assert result.returncode == 0, result.stderr
    assert "script-ok" in result.stdout


def test_apk_inference_does_not_import_script_stack() -> None:
    code = """
import sys

class Block:
    def find_spec(self, fullname, path=None, target=None):
        if fullname in ('malguard.mobile.script_inference', 'malguard.ml.script_schema'):
            raise ImportError('blocked: ' + fullname)
        return None

sys.meta_path.insert(0, Block())
from malguard.mobile.apk_inference import ApkInferenceService
assert 'malguard.mobile.script_inference' not in sys.modules
assert 'malguard.ml.script_schema' not in sys.modules
print('apk-ok')
"""
    result = _run(code)
    assert result.returncode == 0, result.stderr
    assert "apk-ok" in result.stdout


def test_package_public_names_are_lazy() -> None:
    code = """
import sys

class Block:
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'xgboost':
            raise ImportError('blocked: ' + fullname)
        return None

sys.meta_path.insert(0, Block())
import malguard.mobile as mobile
service = mobile.ScriptInferenceService
assert service.__name__ == 'ScriptInferenceService'
assert 'xgboost' not in sys.modules
print('lazy-ok')
"""
    result = _run(code)
    assert result.returncode == 0, result.stderr
    assert "lazy-ok" in result.stdout
