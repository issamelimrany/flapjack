from fastapi import APIRouter, HTTPException
from app.models.schemas import UrlRequest, AnalysisResult
from app.services import analyzer

router = APIRouter()

@router.post("/analyze", response_model=AnalysisResult)
async def analyze_url_endpoint(request: UrlRequest):
    """
    Analyzes a URL for cybersecurity indicators.
    """
    try:
        result = await analyzer.analyze_url(request.url, request.scan_content)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
