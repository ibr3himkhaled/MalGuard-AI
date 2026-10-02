"""Test worker that exits before it ever reports ready."""

from __future__ import annotations

import sys

if __name__ == "__main__":
    sys.exit(9)
