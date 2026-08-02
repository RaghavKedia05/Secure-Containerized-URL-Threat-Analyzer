from fastapi import APIRouter, Depends

from app.api.dependencies import require_admin
from app.db.models import User

router = APIRouter(prefix="/admin", tags=["administration"])


@router.get("/status")
def admin_status(user: User = Depends(require_admin)) -> dict[str, str]:
    return {"status": "ok", "role": user.role.value}

