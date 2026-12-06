"""Output contracts for structured LLM tasks (validated with Pydantic)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["critical", "high", "medium", "low", "info"]


class TriageOut(BaseModel):
    verdict: Literal["likely_true", "likely_false_positive", "uncertain"]
    severity: Severity
    confidence: Literal["high", "medium", "low"]
    reason: str = Field(min_length=10, max_length=1500)
    exploitability: str = Field(default="", max_length=1200)
    impact: str = Field(default="", max_length=1200)
    root_cause: str = Field(default="", max_length=1200)
    remediation: str = Field(default="", max_length=2000)
    references: list[str] = Field(default_factory=list, max_length=12)

    @field_validator("severity", mode="before")
    @classmethod
    def _sev(cls, v):
        v = str(v).lower().strip()
        return {"informational": "info", "moderate": "medium"}.get(v, v)

    @field_validator("verdict", "confidence", mode="before")
    @classmethod
    def _lower(cls, v):
        return str(v).lower().strip().replace(" ", "_")


class FileSummaryOut(BaseModel):
    purpose: str = Field(min_length=5, max_length=600)
    summary: str = Field(min_length=10, max_length=2500)
    key_functions: list[dict] = Field(default_factory=list, max_length=25)   # {name, does}
    inputs: list[str] = Field(default_factory=list, max_length=15)
    outputs: list[str] = Field(default_factory=list, max_length=15)
    interactions: list[str] = Field(default_factory=list, max_length=15)
    security_notes: list[str] = Field(default_factory=list, max_length=10)


class ProjectSummaryOut(BaseModel):
    overview: str = Field(min_length=20, max_length=3000)
    architecture: str = Field(default="", max_length=3000)
    data_flow: str = Field(default="", max_length=2000)
    authentication: str = Field(default="", max_length=1500)
    notable_risks: list[str] = Field(default_factory=list, max_length=10)


class PatchBlock(BaseModel):
    file: str = Field(min_length=1, max_length=400)
    find: str = Field(min_length=1, max_length=8000)
    replace: str = Field(max_length=12000)


class FixOut(BaseModel):
    explanation: str = Field(min_length=10, max_length=3000)
    blocks: list[PatchBlock] = Field(min_length=1, max_length=8)
    notes: str = Field(default="", max_length=1500)


class ReviewOut(BaseModel):
    addresses_root_cause: bool
    introduces_new_issue: bool
    behaviour_change: Literal["none", "minor", "significant"]
    comments: str = Field(default="", max_length=1500)

    @field_validator("behaviour_change", mode="before")
    @classmethod
    def _bc(cls, v):
        return str(v).lower().strip()


class LLMOnlyFinding(BaseModel):
    category: str
    line: int
    severity: Severity = "medium"
    explanation: str = ""

    @field_validator("severity", mode="before")
    @classmethod
    def _sev(cls, v):
        v = str(v).lower().strip()
        return {"informational": "info", "moderate": "medium"}.get(v, v if v in
                ("critical", "high", "medium", "low", "info") else "medium")


class LLMOnlyOut(BaseModel):
    findings: list[LLMOnlyFinding] = Field(default_factory=list, max_length=40)


class ChatPlanOut(BaseModel):
    """Not used for answers (those are free text) — kept for router fallback."""
    intent: str
    targets: list[str] = Field(default_factory=list)
