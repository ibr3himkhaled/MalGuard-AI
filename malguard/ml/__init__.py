"""MalGuard machine-learning package.

Importing this package installs the name-only compatibility alias the recovered
EMBER2024 ``thrember`` reference needs from the pinned ``signify`` release. The
call is idempotent and costs nothing when the alias is already present.
"""

from malguard.ml._thrember_compat import ensure_thrember_compat as _ensure_compat

_ensure_compat()
del _ensure_compat
