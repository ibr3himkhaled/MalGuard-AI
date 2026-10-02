"""Runs the real worker protocol while also writing junk to stdout.

``malguard.execution.worker`` moves the parent's stdout pipe onto a private fd
and repoints fd 1 at stderr precisely so that a library printing to stdout
cannot desynchronise the frame stream. This fixture proves that.
"""

from __future__ import annotations

import sys

from malguard.execution import worker as real_worker

if __name__ == "__main__":
    proto = real_worker._detach_stdout()
    print("NOISE: this line must never reach the parent", flush=True)
    sys.stdout.write("MORE NOISE\n")
    sys.stdout.flush()
    sys.exit(real_worker.serve(proto))
