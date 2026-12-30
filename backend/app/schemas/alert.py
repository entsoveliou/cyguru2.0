from pydantic import BaseModel
from uuid import UUID
from datetime import datetime


class BlacklistCreate(BaseModel):
    rule_id: str
    reason: str | None = None
    expires_at: datetime | None = None


class BlacklistResponse(BaseModel):
    id: UUID
    rule_id: str
    reason: str | None
    expires_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class AlertAnalysisResponse(BaseModel):
    rule_id: str
    description: str
    recommended_actions: str | None
    severity_label: str | None

    model_config = {"from_attributes": True}
