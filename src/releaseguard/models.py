from typing import Literal

from pydantic import BaseModel

Severity = Literal["critical", "high", "medium", "low", "info"]


class Finding(BaseModel, frozen=True):
    rule: str
    severity: Severity
    file: str
    evidence: str
    explanation: str
    remediation: str
    subject: str = ""
    simulated: bool = False
