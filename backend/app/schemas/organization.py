from pydantic import BaseModel, EmailStr
from uuid import UUID
from datetime import datetime
from app.models.db_models import UserRole


class OrganizationCreate(BaseModel):
    name: str
    slug: str
    wazuh_manager_id: UUID | None = None


class OrganizationUpdate(BaseModel):
    name: str | None = None
    is_active: bool | None = None
    wazuh_manager_id: UUID | None = None


class OrganizationResponse(BaseModel):
    id: UUID
    name: str
    slug: str
    is_active: bool
    created_at: datetime
    wazuh_manager_id: UUID | None

    model_config = {"from_attributes": True}


class UserCreate(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    role: UserRole = UserRole.ORG_VIEWER
    organization_id: UUID | None = None


class UserUpdate(BaseModel):
    full_name: str | None = None
    role: UserRole | None = None
    is_active: bool | None = None


class UserResponse(BaseModel):
    id: UUID
    email: str
    full_name: str
    role: UserRole
    is_active: bool
    mfa_enabled: bool
    organization_id: UUID | None
    created_at: datetime

    model_config = {"from_attributes": True}


class WazuhManagerCreate(BaseModel):
    name: str
    internal_ip: str
    external_ip: str | None = None
    opensearch_ip: str
    api_port: int = 55000
    opensearch_port: int = 9200
    api_username: str
    api_password: str
    opensearch_username: str
    opensearch_password: str


class WazuhManagerResponse(BaseModel):
    id: UUID
    name: str
    internal_ip: str
    external_ip: str | None
    opensearch_ip: str
    api_port: int
    opensearch_port: int
    api_username: str
    created_at: datetime

    model_config = {"from_attributes": True}
