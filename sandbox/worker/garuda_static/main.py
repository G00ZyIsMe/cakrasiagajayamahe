"""Worker entrypoint — reads sample from stdin, writes StaticResult JSON to stdout.

Runs as non-root, no network, read-only FS. Single-shot per container.
Usage: cat sample | python3 -m garuda_static.main
"""
import os
import sys
import json
import signal
from .analyzer import analyze_sample
from .limits import DEFAULT

# Safety bound: must stay below orchestrator JOB_TIMEOUT (120s) so parser bombs self-terminate.
_WATCHDOG = int(os.environ.get("GARUDA_WATCHDOG", "110"))


def _on_alarm(signum, frame):
    print(json.dumps({"status": "error", "detail": f"worker watchdog {_WATCHDOG}s exceeded"}))
    sys.stdout.flush()
    sys.exit(4)


def main() -> int:
    signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(_WATCHDOG)
    try:
        data = sys.stdin.buffer.read(DEFAULT.max_sample + 1)
        if len(data) > DEFAULT.max_sample:
            print(json.dumps({"status": "error", "detail": "sample too large"}))
            return 2
        res = analyze_sample(data, DEFAULT)
        print(json.dumps(res))
        return 0
    except Exception as e:
        print(json.dumps({"status": "error", "detail": f"{type(e).__name__}: {e}"}))
        return 3
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
