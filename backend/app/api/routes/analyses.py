from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.api.dependencies import get_current_user, require_admin
from app.core.config import settings
from app.db.models import Analysis, AuditEvent, User
from app.db.session import get_db
from app.schemas.analysis import AnalysisRead, HistoryResponse, URLSubmission
from app.services.url_tools import InvalidURL, classify_threat, normalize_url
from app.services.virustotal import VirusTotalClient, VirusTotalError, VirusTotalRateLimited, get_virustotal_client

router = APIRouter(prefix="/analyses", tags=["URL analysis"])
limiter = Limiter(key_func=get_remote_address)


@router.post("", response_model=AnalysisRead, status_code=status.HTTP_201_CREATED)
@limiter.limit(lambda: f"{settings.rate_limit_per_minute}/minute")
async def create_analysis(
    request: Request,
    payload: URLSubmission,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    vt: VirusTotalClient = Depends(get_virustotal_client),
) -> AnalysisRead:
    try:
        normalized = normalize_url(payload.url)
    except InvalidURL as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=settings.analysis_cache_minutes)
    cached = db.scalar(
        select(Analysis).where(
            Analysis.user_id == user.id,
            Analysis.normalized_url == normalized.value,
            Analysis.created_at >= cutoff,
        ).order_by(Analysis.created_at.desc())
    )
    if cached:
        db.add(AuditEvent(user_id=user.id, action="analysis.cache_hit", resource_type="analysis", resource_id=str(cached.id), details={"host": normalized.host}))
        db.commit()
        result = AnalysisRead.model_validate(cached)
        result.cached = True
        return result
    try:
        provider_result = await vt.analyze(normalized.value)
    except VirusTotalRateLimited as exc:
        raise HTTPException(status_code=429, detail="Threat intelligence rate limit exceeded", headers={"Retry-After": "60"}) from exc
    except VirusTotalError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    classification, score, explanation = classify_threat(provider_result.stats)
    analysis = Analysis(
        user_id=user.id,
        original_url=payload.url.strip(),
        normalized_url=normalized.value,
        url_host=normalized.host,
        classification=classification,
        threat_score=score,
        explanation=explanation,
        vendor_results=provider_result.vendor_results,
        provider_analysis_id=provider_result.analysis_id,
        **{key: provider_result.stats.get(key, 0) for key in ("malicious", "suspicious", "harmless", "undetected")},
    )
    db.add(analysis)
    db.flush()
    db.add(AuditEvent(user_id=user.id, action="analysis.completed", resource_type="analysis", resource_id=str(analysis.id), details={"host": normalized.host, "classification": classification}))
    db.commit()
    db.refresh(analysis)
    return AnalysisRead.model_validate(analysis)


def history_query(db: Session, user_id: int | None, search: str | None, classification: str | None, limit: int, offset: int) -> HistoryResponse:
    filters = []
    if user_id is not None:
        filters.append(Analysis.user_id == user_id)
    if search:
        safe_search = search.replace("%", "\\%").replace("_", "\\_")
        filters.append(or_(Analysis.url_host.ilike(f"%{safe_search}%", escape="\\"), Analysis.normalized_url.ilike(f"%{safe_search}%", escape="\\")))
    if classification:
        filters.append(func.lower(Analysis.classification) == classification.lower())
    total = db.scalar(select(func.count()).select_from(Analysis).where(*filters)) or 0
    items = db.scalars(select(Analysis).where(*filters).order_by(Analysis.created_at.desc()).limit(limit).offset(offset)).all()
    return HistoryResponse(items=[AnalysisRead.model_validate(item) for item in items], total=total, limit=limit, offset=offset)


@router.get("", response_model=HistoryResponse)
def own_history(
    search: str | None = Query(default=None, max_length=200),
    classification: str | None = Query(default=None, pattern="^(?i:safe|suspicious|malicious)$"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> HistoryResponse:
    return history_query(db, user.id, search, classification, limit, offset)


@router.get("/{analysis_id}", response_model=AnalysisRead)
def get_analysis(analysis_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Analysis:
    analysis = db.get(Analysis, analysis_id)
    if analysis is None or analysis.user_id != user.id:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis


admin_router = APIRouter(prefix="/admin/analyses", tags=["administration"])


@admin_router.get("", response_model=HistoryResponse)
def all_history(
    search: str | None = Query(default=None, max_length=200),
    classification: str | None = Query(default=None, pattern="^(?i:safe|suspicious|malicious)$"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> HistoryResponse:
    return history_query(db, None, search, classification, limit, offset)

