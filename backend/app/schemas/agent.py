from pydantic import BaseModel
from uuid import UUID
from datetime import datetime
from app.models.db_models import AgentType


class AgentResponse(BaseModel):
    id: UUID
    wazuh_agent_id: str
    agent_name: str
    agent_type: AgentType
    os_platform: str | None
    os_version: str | None
    ip_address: str | None
    status: str | None
    last_seen: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class AgentTypeUpdate(BaseModel):
    agent_type: AgentType
