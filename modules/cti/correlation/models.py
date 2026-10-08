"""
Correlation data models.

IMPORTANT: Correlation is evidence of similarity/association, NOT proof that
two services share the same operator. All output must clearly state this.
"""
from typing import Optional
from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    """A single piece of evidence linking two sites."""
    evidence_type: str          # 'shared_ioc', 'shared_media', 'shared_fingerprint'
    description: str
    indicator_type: Optional[str] = None
    indicator_value: Optional[str] = None
    weight: str = "medium"       # 'strong', 'medium', 'weak'


class CorrelationResult(BaseModel):
    """
    Result of correlating two sites.

    DISCLAIMER: Correlation is evidence of similarity or association.
    It is NOT proof of a shared operator or attribution.
    """
    site_a_id: int
    site_b_id: int
    site_a_url: str
    site_b_url: str
    confidence: str              # 'high', 'medium', 'low'
    evidence: list[EvidenceItem] = Field(default_factory=list)
    disclaimer: str = (
        "Correlation indicates similarity/association between observed indicators. "
        "This is NOT proof of shared operator or attribution."
    )

    def summary(self) -> str:
        """Human-readable correlation summary."""
        lines = [
            f"Site A: {self.site_a_url}",
            f"Site B: {self.site_b_url}",
            f"Confidence: {self.confidence.upper()}",
            "",
            "Evidence:",
        ]
        for ev in self.evidence:
            lines.append(f"  - {ev.description} [{ev.weight}]")
        lines.append("")
        lines.append(f"⚠️  {self.disclaimer}")
        return "\n".join(lines)
