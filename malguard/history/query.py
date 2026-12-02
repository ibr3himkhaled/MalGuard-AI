"""Server-side pagination, filtering and search over persisted analysis history.

Extracted from :mod:`malguard.api.analysis_store` so the query contract has one
definition that the store, the API route and the dashboard route all share, and
so the bounds and the ownership rule can be unit-tested without a database.

Three properties this module exists to guarantee.

**Bounded work.** Nothing here returns an unbounded set. ``MAX_PAGE_SIZE`` caps
what one page can cost, and every count is a SQL ``COUNT`` rather than the length
of a list that was already materialised. A history page must not degrade because
the history grew.

**Deterministic order.** ``created_at`` alone is not a total order. Timestamps
come from the clock, so a batch of analyses accepted in the same millisecond has
no defined relative order, and ``LIMIT``/``OFFSET`` over such an order silently
drops and repeats rows across pages. Every ordering here therefore ends with
``external_id``, which is unique, so a row has exactly one position and page
boundaries cannot move a row from one page to another.

**Ownership decided by the store, not the caller.** ``HistoryQuery`` carries the
authenticated principal's identity and role; it cannot be constructed with
"give me everything" without saying so as an administrator. There is no request
parameter that widens the scope.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

#: Default rows per page. Deliberately modest: each row is a hydrated analysis
#: with its detection, risk and finding children, not a projection.
DEFAULT_PAGE_SIZE = 25

#: Hard ceiling on ``page_size``. A client asking for 100000 rows gets this
#: instead, silently clamped, rather than the server trying to oblige.
MAX_PAGE_SIZE = 200

#: Longest search term accepted. Beyond this the term is rejected rather than
#: truncated, so a client cannot believe it searched for something it did not.
MAX_SEARCH_LENGTH = 128

#: Longest ISO date accepted for a range bound.
MAX_DATE_LENGTH = 32

#: File types that may be requested as a filter. An unknown value is rejected
#: rather than ignored, so a typo does not silently widen the result set.
KNOWN_FILTER_VERDICTS = (
    "malicious",
    "suspicious",
    "low_risk",
    "benign",
    "inconclusive",
    "failed",
)

_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class InvalidHistoryQuery(ValueError):
    """Raised when a pagination or filter parameter cannot be honoured.

    Carries a caller-safe message. The API turns it into a 400; it must never
    reach a template or a log line containing internals.
    """


@dataclass(frozen=True)
class HistoryQuery:
    """One validated, ownership-scoped request for a page of history.

    ``owner_user_id`` is the caller's **M5** user id -- the value in
    ``Principal.user_id`` -- and not the M7 ``users.id`` surrogate key. The two
    are different strings, and the mismatch is silent: an authorization check
    written against the surrogate compares a real id to a real id, always
    differs, and therefore always falls through to the shared-history branch.
    The M5 id is stable across renames, which ``username`` is not.
    """

    owner_user_id: str | None = None
    include_all: bool = False
    page: int = 1
    page_size: int = DEFAULT_PAGE_SIZE
    verdict: str | None = None
    file_type: str | None = None
    date_from: str | None = None
    date_to: str | None = None
    search: str | None = None

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size

    @property
    def is_admin_view(self) -> bool:
        return self.include_all


@dataclass(frozen=True)
class HistoryPage:
    """A page of history plus the counts the UI needs to paginate honestly.

    ``total`` counts every row matching the filters, not the rows on this page.
    Reporting ``len(items)`` as the total is what makes a paginated list claim
    to hold less history than it does.
    """

    items: list
    total: int
    page: int
    page_size: int
    verdict_counts: dict[str, int] = field(default_factory=dict)

    @property
    def page_count(self) -> int:
        if self.page_size <= 0:
            return 1
        return max(1, -(-self.total // self.page_size))

    @property
    def offset(self) -> int:
        """Where this page starts, for the ``first``/``last`` item numbers.

        Derived here rather than read off the query: the page is what the client
        is told, and a caller that clamps ``page`` against the real total builds
        the page object, not the query. Reading ``query.offset`` instead would
        report a row range for a page that was never served.
        """
        return (self.page - 1) * self.page_size

    @property
    def has_previous(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.page_count

    @property
    def first_item_number(self) -> int:
        """1-based number of the first row on this page, or 0 if it has none.

        Keyed off the rows actually on the page rather than off ``total``. A
        client asking for page 99 of a one-page history gets an empty page, and
        "rows 2451-2455 of 1" is not a sentence a UI can render.
        """
        return 0 if not self.items else self.offset + 1

    @property
    def last_item_number(self) -> int:
        return 0 if not self.items else self.offset + len(self.items)

    def window(self) -> range:
        """Page numbers to render, with the current page always centred."""
        last = self.page_count
        if last <= 7:
            return range(1, last + 1)
        start = max(1, min(self.page - 3, last - 6))
        return range(start, min(start + 6, last) + 1)


def coerce_page(raw: object, *, default: int = 1) -> int:
    """Parse a 1-based page number, rejecting anything not a positive integer."""
    if raw is None or raw == "":
        return default
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        raise InvalidHistoryQuery("page must be a whole number") from None
    if value < 1:
        raise InvalidHistoryQuery("page must be 1 or greater")
    # A page far past the end is clamped by the caller against the real total;
    # this bound only stops an absurd value turning into a huge OFFSET.
    if value > 1_000_000:
        raise InvalidHistoryQuery("page is out of range")
    return value


def coerce_page_size(raw: object, *, default: int = DEFAULT_PAGE_SIZE) -> int:
    """Parse a page size, clamped to ``MAX_PAGE_SIZE``.

    Over-large values are clamped rather than rejected: a client asking for a
    big page gets the biggest page we are willing to serve, which is a better
    outcome than an error for a request that was merely optimistic.
    """
    if raw is None or raw == "":
        return default
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        raise InvalidHistoryQuery("page_size must be a whole number") from None
    if value < 1:
        raise InvalidHistoryQuery("page_size must be 1 or greater")
    return min(value, MAX_PAGE_SIZE)


def coerce_verdict(raw: object, known: tuple[str, ...] = KNOWN_FILTER_VERDICTS) -> str | None:
    if raw is None or str(raw).strip() == "":
        return None
    value = str(raw).strip().lower()
    if value not in known:
        raise InvalidHistoryQuery("verdict must be one of: " + ", ".join(known))
    return value


def coerce_file_type(raw: object, known: frozenset[str] | None) -> str | None:
    if raw is None or str(raw).strip() == "":
        return None
    value = str(raw).strip().lower()
    if known and value not in known:
        raise InvalidHistoryQuery("file_type is not a format this build recognises")
    return value


def coerce_date(raw: object, label: str) -> str | None:
    """Validate a ``YYYY-MM-DD`` bound.

    The calendar is checked here, not at the point of use. A shape check alone
    lets ``2026-13-01`` through, and the failure then surfaces deep inside the
    store as a ``ValueError`` from ``strptime`` -- after the route has already
    decided the request was acceptable. A rejected filter must be rejected
    before it reaches a query.
    """
    if raw is None or str(raw).strip() == "":
        return None
    value = str(raw).strip()
    if len(value) > MAX_DATE_LENGTH or not _ISO_DATE.match(value):
        raise InvalidHistoryQuery(f"{label} must be a date in YYYY-MM-DD form")
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        raise InvalidHistoryQuery(f"{label} is not a real calendar date") from None
    return value


def coerce_search(raw: object) -> str | None:
    """Validate and normalise a search term.

    The term is matched against the file name and the SHA-256 only. It is never
    matched against ``upload_path``, and it is passed to the database as a bound
    parameter, so neither a crafted term nor a crafted filename can reach a
    filesystem path or change the query's shape.
    """
    if raw is None:
        return None
    value = str(raw).strip()
    if not value:
        return None
    if len(value) > MAX_SEARCH_LENGTH:
        raise InvalidHistoryQuery(f"search term must be at most {MAX_SEARCH_LENGTH} characters")
    return value


def escape_like(term: str) -> str:
    """Escape LIKE wildcards so a search for ``100%`` is a literal search.

    SQLAlchemy's ``like()`` is case sensitive, so the pattern is used for both
    cases explicitly rather than relying on an unspecified collation.
    """
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def build_query(
    raw_page: object = None,
    raw_page_size: object = None,
    *,
    owner_user_id: str | None = None,
    include_all: bool = False,
    verdict: object = None,
    file_type: object = None,
    date_from: object = None,
    date_to: object = None,
    search: object = None,
    known_file_types: frozenset[str] | None = None,
) -> HistoryQuery:
    """Validate raw request parameters into a :class:`HistoryQuery`."""
    return HistoryQuery(
        owner_user_id=owner_user_id,
        include_all=include_all,
        page=coerce_page(raw_page),
        page_size=coerce_page_size(raw_page_size),
        verdict=coerce_verdict(verdict),
        file_type=coerce_file_type(file_type, known_file_types),
        date_from=coerce_date(date_from, "date_from"),
        date_to=coerce_date(date_to, "date_to"),
        search=coerce_search(search),
    )
