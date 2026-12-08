"""Authenticated cabinet API for updates using an explicit service selection."""
from hashlib import sha256
from hmac import compare_digest
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from core.routing_groups import GROUP_IDS, catalog, normalize_groups


def authorize(request: Request, x_api_key: str = Header(default="")):
    configured = request.app.state.config.routing_api_key
    if not configured or not compare_digest(configured.encode(), x_api_key.encode()):
        raise HTTPException(401, "Отсутствует или неверен API-ключ.")


router = APIRouter(prefix="/api/v1", dependencies=[Depends(authorize)])


class RoutingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(min_length=1, max_length=250)
    groups: list[str] = Field(min_length=1, max_length=len(GROUP_IDS))


@router.get("/routing-groups")
def routing_catalog():
    return catalog()


@router.post("/routing-jobs", status_code=202)
def create_routing_job(payload: RoutingUpdate, request: Request):
    db = request.app.state.db
    target = next((row for row in db.list_routers() if row["address"] == payload.hostname), None)
    if target is None:
        raise HTTPException(404, "Роутер отсутствует в списке устройств сервиса обновления.")
    try:
        groups = normalize_groups(payload.groups)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        project = request.app.state.config.project_dir
        revisions = [str((project / filename).stat().st_mtime_ns)
                     for filename in ("geosite.dat", "geoip.dat", "preset-services-only.txt")]
    except OSError as exc:
        raise HTTPException(503, "Не удалось подготовить списки для выбранных групп.") from exc

    external_id = str(uuid4())
    try:
        job_id = db.create_job(
            "update", {"routing_groups": groups}, [target], external_id=external_id
        )
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    db.add_event(job_id, "info", "queue", "Задача с выбранными группами добавлена в очередь.")
    request.app.state.jobs.notify()
    return {
        "job_id": external_id,
        "status": "queued",
        "groups": groups,
        "version": sha256("|".join(revisions + groups).encode()).hexdigest()[:24],
    }


@router.get("/routing-jobs/{external_id}")
def routing_job_status(external_id: UUID, request: Request):
    job = request.app.state.db.get_external_job(str(external_id))
    if job is None:
        raise HTTPException(404, "Задача не найдена.")
    status = {
        "success": "succeeded",
        "interrupted": "failed",
        "cancelled": "failed",
        "waiting": "running",
    }.get(job["status"], job["status"])
    return {"status": status}
