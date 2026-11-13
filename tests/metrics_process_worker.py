"""Line-protocol worker used by the metrics process-scope test.

This is a test helper, not application code. It imports the real application
metrics module and keeps it alive for the life of the process, so a snapshot
reflects only what this process recorded.

The point of the helper is to prove a *property of the design*: the collector is
an in-memory, per-process singleton. Two API processes do not share counters,
and a fresh process starts at zero even after another process has recorded
traffic.
"""

from __future__ import annotations

import json
import os
import sys

from malguard.monitoring import metrics


def main() -> int:
    for line in sys.stdin:
        command = json.loads(line)
        action = command.get("action")

        if action == "snapshot":
            response = {"pid": os.getpid(), "snapshot": metrics.get_metrics_snapshot()}
        elif action == "record_request":
            metrics.record_analysis_request(command["file_type"])
            response = {"pid": os.getpid(), "recorded": "request"}
        elif action == "record_routing":
            metrics.record_routing(command["model_family"])
            response = {"pid": os.getpid(), "recorded": "routing"}
        elif action == "record_error":
            metrics.record_prediction_error(command["error_type"])
            response = {"pid": os.getpid(), "recorded": "error"}
        elif action == "reset":
            metrics.reset_metrics()
            response = {"pid": os.getpid(), "reset": True}
        else:
            response = {"error": f"unknown action {action!r}"}

        print(json.dumps(response), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
