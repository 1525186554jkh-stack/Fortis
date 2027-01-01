from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
FrameworkName = Literal[
    "NIST_CSF",
    "OWASP_TOP10",
    "CIS_CONTROLS",
    "MITRE_ATTACK",
    "CWE_TOP25",
    "NIST_800-53",
    "ISO_27001",
    "SOC_2",
    "PCI_DSS",
    "GDPR",
    "HIPAA",
    "CIS_BENCHMARKS",
]


class Finding(BaseModel):
    title: str
    severity: SeverityLevel
    description: str
    evidence: str = Field(description="Quoted or paraphrased evidence from the source document")
    source_file: Optional[str] = None
    framework: Optional[FrameworkName] = None
    control_id: Optional[str] = None
    remediation: str
    @field_validator("framework", mode="before")
    @classmethod
    def normalize_framework(cls, v):
        if v is None or not isinstance(v, str):
            return v

        cleaned = v.strip().upper().replace(" ", "_").replace("/", "_")

        if cleaned == "NIST_800_53":
            return "NIST_800-53"

        return cleaned

class SecurityReport(BaseModel):
    title: str
    client_context: str = Field(description="One-paragraph summary of what was reviewed")
    scope: str
    executive_summary: str
    findings: List[Finding]
    overall_risk_rating: SeverityLevel
    recommendations_summary: List[str]
    diagram: Optional[str] = Field(default=None, description="Optional mermaid flowchart source describing the client architecture or data flow")

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def severity_counts(report: SecurityReport) -> Dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in report.findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
    return counts


def framework_counts(report: SecurityReport) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in report.findings:
        if finding.framework:
            counts[finding.framework] = counts.get(finding.framework, 0) + 1
    return counts
