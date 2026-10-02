"""Execution isolation layer (milestone M4).

Import the concrete modules directly -- ``malguard.execution.pool`` in the API
process and ``malguard.execution.worker`` in a worker process. This package
deliberately exports nothing so that importing
:mod:`malguard.execution.contracts` (which the worker needs) can never drag the
FastAPI application or the analysis history store into a worker process.
"""
