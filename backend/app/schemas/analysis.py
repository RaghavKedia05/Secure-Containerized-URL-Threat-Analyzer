from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class URLSubmission(BaseModel):
    url: str = Field(min_length=8, max_length=2048)


class VendorResult(BaseModel):
    vendor: str
    category: str
    result: str | None = None


class AnalysisRead(BaseModel):
    id: int
    user_id: int
    original_url: str
    normalized_url: str
    url_host: str
    classification: str
    threat_score: int
    malicious: int
    suspicious: int
    harmless: int
    undetected: int
    explanation: str
    vendor_results: list[VendorResult]
    created_at: datetime
    cached: bool = False
    model_config = ConfigDict(from_attributes=True)


class HistoryResponse(BaseModel):
    items: list[AnalysisRead]
    total: int
    limit: int
    offset: int

