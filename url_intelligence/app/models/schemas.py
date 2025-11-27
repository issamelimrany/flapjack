from pydantic import BaseModel, Field, HttpUrl
from typing import List, Optional

class UrlRequest(BaseModel):
    url: str = Field(..., description="The URL to analyze", json_schema_extra={"example": "http://example.com"})

class UrlFeatures(BaseModel):
    scheme: str
    netloc: str
    path: str
    query: str
    fragment: str
    domain: str
    subdomain: str
    suffix: str
    is_ip_address: bool
    entropy: float
    length: int
    suspicious_keywords: List[str]
    has_suspicious_keywords: bool

class AnalysisResult(BaseModel):
    url: str
    features: UrlFeatures
    risk_score: float = Field(..., description="Calculated risk score (0-100)")
    verdict: str = Field(..., description="Safe, Suspicious, or Malicious")
