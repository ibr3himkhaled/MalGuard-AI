from __future__ import annotations

from malguard.common.utils.logger import get_logger
from malguard.datasets.adapters.bodmas_adapter import BODMASAdapter
from malguard.datasets.adapters.cic_maldroid_adapter import CICMalDroidAdapter
from malguard.datasets.adapters.contagio_pdf_adapter import ContagioPDFAdapter
from malguard.datasets.adapters.drebin_adapter import DrebinAdapter
from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter
from malguard.datasets.adapters.ember_adapter import EmberAdapter
from malguard.datasets.adapters.powershell_adapter import PowerShellAdapter
from malguard.datasets.adapters.sorel_adapter import SORELAdapter
from malguard.datasets.base import BaseDatasetAdapter
from malguard.datasets.manager import DatasetManager

logger = get_logger("dataset_registry")


def register_default_datasets(manager: DatasetManager) -> None:
    adapters: list[BaseDatasetAdapter] = [
        EmberAdapter(),
        Ember2024Adapter(file_type="pe"),
        Ember2024Adapter(file_type="apk"),
        Ember2024Adapter(file_type="pdf"),
        BODMASAdapter(),
        SORELAdapter(),
        DrebinAdapter(),
        CICMalDroidAdapter(),
        ContagioPDFAdapter(),
        PowerShellAdapter(),
    ]

    for adapter in adapters:
        try:
            manager.register(adapter)
            logger.info(f"Registered dataset: {adapter.name} v{adapter.version}")
        except Exception as e:
            logger.error(f"Failed to register {adapter.name}: {e}")
