"""Analysis-history query helpers.

``malguard.history`` holds the request-shaped half of history browsing: parsing
and bounding pagination, filtering and search parameters. The database half
stays in :mod:`malguard.api.analysis_store`, which owns the schema. Keeping the
two apart means the bounds and the ownership rule are testable without a
database, and means the store is not the only place that decides how large a
page may be.
"""

from __future__ import annotations
