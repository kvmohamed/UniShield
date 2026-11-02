"""Advisory response playbooks (viewer). UniShield executes none of the steps; they are text for responders."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from unishield.api.deps import get_context
from unishield.api.state import AppContext
from unishield.api.security import require_viewer
from unishield.playbooks import NOTICE, PLAYBOOKS, render, site_source
from unishield.schemas.alert import ThreatClass

router = APIRouter(tags=["playbooks"])


@router.get("/playbooks", summary="Response playbooks per threat class (advisory)",
            dependencies=[Depends(require_viewer)])
def list_playbooks() -> dict[str, Any]:
    return {"notice": NOTICE, "site_file": site_source(),
            "playbooks": [{"threat_class": t.value, "title": pb.title} for t, pb in PLAYBOOKS.items()]}


@router.get("/playbooks/{threat_class}", summary="The playbook of one threat class",
            dependencies=[Depends(require_viewer)])
def get_playbook(threat_class: ThreatClass) -> dict[str, Any]:
    return render(threat_class)


@router.get("/alerts/{alert_id}/playbook", summary="The playbook for one alert, with its addresses filled in",
            dependencies=[Depends(require_viewer)])
def alert_playbook(alert_id: str, ctx: AppContext = Depends(get_context)) -> dict[str, Any]:
    alert = ctx.repository.get(alert_id) if len(alert_id) <= 32 else None
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return render(alert.threat_class, alert)
