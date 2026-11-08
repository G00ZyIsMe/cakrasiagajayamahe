"""CAKRA SIAGA static analysis worker — isolated, no-execution malware triage.

Static-only: NEVER executes the sample. Parses bytes, computes hashes, entropy,
strings, ELF/PE structure, and evaluates literal rules. Every stage returns a
bounded, typed result. A 'clean' verdict is NEVER emitted — only 'no indicators
found by profile static-v1', which is not a guarantee of safety.
"""

__version__ = "static-v1"
ANALYZER_VERSION = "garuda-static/1.0.0"
