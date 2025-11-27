from pydantic import BaseModel, Field, HttpUrl
from typing import List, Optional

class UrlRequest(BaseModel):
    url: str = Field(..., description="The URL to analyze", json_schema_extra={"example": "http://example.com"})
    scan_content: bool = Field(False, description="Whether to fetch and analyze page content")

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

class ContentFeatures(BaseModel):
    title: Optional[str] = None
    has_login_form: bool = False
    external_form_actions: List[str] = []
    external_scripts: List[str] = []

class AnalysisResult(BaseModel):
    url: str
    features: UrlFeatures
    content_features: Optional[ContentFeatures] = None
    risk_score: float = Field(..., description="Calculated risk score (0-100)")
    verdict: str = Field(..., description="Safe, Suspicious, or Malicious")
