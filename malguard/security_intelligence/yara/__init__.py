"""YARA signature detection package for MalGuard Security Intelligence Layer.

Provides:

* :class:`malguard.security_intelligence.yara.engine.YaraEngine` — abstract
  engine interface.
* :class:`malguard.security_intelligence.yara.engine.UnavailableYaraEngine` —
  stub when no YARA implementation is installed.
* :class:`malguard.security_intelligence.yara.engine.load_yara_engine` —
  module-level singleton engine instance.
* :class:`malguard.security_intelligence.yara.rules.YaraRuleManager` — rule
  management and manifest generation.
* :class:`malguard.security_intelligence.yara.scanner.YaraScanner` — safe,
  bounded file scanning with evidence production.
"""

from malguard.security_intelligence.yara.engine import (
    UnavailableYaraEngine,
    YaraEngine,
    YaraEngineType,
    YaraMatch,
    YaraScanResult,
    load_yara_engine,
)
from malguard.security_intelligence.yara.rules import (
    MALGUARD_CUSTOM_RULES,
    YaraRule,
    YaraRuleCategory,
    YaraRuleManager,
    YaraRuleMetadata,
    build_default_rule_manager,
)
from malguard.security_intelligence.yara.scanner import YaraScanConfig, YaraScanner

__all__ = [
    "YaraEngineType",
    "YaraMatch",
    "YaraScanResult",
    "YaraEngine",
    "UnavailableYaraEngine",
    "load_yara_engine",
    "YaraRuleCategory",
    "YaraRuleMetadata",
    "YaraRule",
    "YaraRuleManager",
    "MALGUARD_CUSTOM_RULES",
    "build_default_rule_manager",
    "YaraScanConfig",
    "YaraScanner",
]
