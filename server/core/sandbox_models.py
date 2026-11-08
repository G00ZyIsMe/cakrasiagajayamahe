"""Sandbox job/result models — pydantic, immutable custody."""
from pydantic import BaseModel, Field
import time


class SandboxJob(BaseModel):
    job_id: str
    ts: float = Field(default_factory=time.time)
    filename: str
    size: int
    sha256: str
    sha512: str
    source: str = "ui"           # ui | agent | patrol | siem
    submitted_by: str = "operator"
    status: str = "queued"        # queued | running | done | error
    profile: str = "static-v1"


class SandboxResult(BaseModel):
    job_id: str
    ts: float = Field(default_factory=time.time)
    sha256: str
    analyzer: str
    profile: str
    verdict: str                  # no-indicators | N-indicators | error
    indicators_json: str = "[]"   # serialized indicator list
    stages_json: str = "{}"       # serialized stage results
    filetype: str = "DATA"
    elapsed_ms: int = 0
    custody_hash: str = ""        # sha256 of canonical result (integrity)
    status: str = "ok"            # ok | error
    error: str = ""
