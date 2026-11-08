"""Bounded resource limits — prevents parser bomb / memory exhaustion on adversarial input."""
from dataclasses import dataclass


@dataclass(frozen=True)
class AnalysisLimits:
    max_sample: int = 32 * 1024 * 1024      # 32 MiB max sample
    max_strings: int = 2000                  # max extracted strings
    max_string_len: int = 256                # per-string cap
    max_sections: int = 256                  # ELF/PE section cap
    max_imports: int = 4096                  # import table cap
    max_output: int = 2 * 1024 * 1024        # 2 MiB result JSON
    entropy_window: int = 64 * 1024          # 64 KiB entropy window
    max_rules: int = 100                     # YARA-like rule cap
    max_rule_literal: int = 256              # per-rule literal bytes


DEFAULT = AnalysisLimits()
