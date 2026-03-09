from fastapi import APIRouter
from app.core.update_manager import reload_all

router = APIRouter()

@router.get("/reload-rules")
def reload_rules():

    reload_all()

    return {"status": "Rules reloaded successfully"}