import uuid
from datetime import datetime
from enum import Enum
from sqlalchemy import (
    Column, String, Boolean, DateTime, ForeignKey,
    Text, Integer, UniqueConstraint, Index,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from app.database import Base


class UserRole(str, Enum):
    SUPER_ADMIN = "SUPER_ADMIN"
    ORG_ADMIN = "ORG_ADMIN"
    ORG_ANALYST = "ORG_ANALYST"
    ORG_VIEWER = "ORG_VIEWER"


class AgentType(str, Enum):
    WORKSTATION = "WORKSTATION"
    SERVER = "SERVER"


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=False)
    role = Column(String(50), nullable=False, default=UserRole.ORG_VIEWER)
    is_active = Column(Boolean, default=True, nullable=False)
    mfa_enabled = Column(Boolean, default=False, nullable=False)
    mfa_secret = Column(String(255), nullable=True)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    organization = relationship("Organization", back_populates="users")
    refresh_tokens = relationship("RefreshToken", back_populates="user", cascade="all, delete-orphan")


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False)
    slug = Column(String(100), unique=True, nullable=False, index=True)
    wazuh_manager_id = Column(UUID(as_uuid=True), ForeignKey("wazuh_managers.id", ondelete="SET NULL"), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    users = relationship("User", back_populates="organization")
    wazuh_manager = relationship("WazuhManager", back_populates="organizations")
    agents = relationship("OrganizationAgent", back_populates="organization", cascade="all, delete-orphan")
    alert_blacklists = relationship("AlertBlacklist", back_populates="organization", cascade="all, delete-orphan")
    certificates = relationship("OrganizationCertificate", back_populates="organization", cascade="all, delete-orphan")
    integrations = relationship("IntegrationConfig", back_populates="organization", cascade="all, delete-orphan")


class WazuhManager(Base):
    __tablename__ = "wazuh_managers"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False)
    internal_ip = Column(String(45), nullable=False)
    external_ip = Column(String(45), nullable=True)
    opensearch_ip = Column(String(45), nullable=False)
    api_port = Column(Integer, default=55000, nullable=False)
    opensearch_port = Column(Integer, default=9200, nullable=False)
    api_username = Column(String(255), nullable=False)
    api_password_encrypted = Column(Text, nullable=False)
    opensearch_username = Column(String(255), nullable=False)
    opensearch_password_encrypted = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    organizations = relationship("Organization", back_populates="wazuh_manager")
    auth_tokens = relationship("WazuhAuthToken", back_populates="manager", cascade="all, delete-orphan")


class WazuhAuthToken(Base):
    __tablename__ = "wazuh_auth_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    manager_id = Column(UUID(as_uuid=True), ForeignKey("wazuh_managers.id", ondelete="CASCADE"), nullable=False)
    token = Column(Text, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    manager = relationship("WazuhManager", back_populates="auth_tokens")


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash = Column(String(255), nullable=False, unique=True, index=True)
    expires_at = Column(DateTime, nullable=False)
    is_revoked = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="refresh_tokens")


class AlertAnalysis(Base):
    __tablename__ = "alert_analysis"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    rule_id = Column(String(50), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=False)
    recommended_actions = Column(Text, nullable=True)
    severity_label = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class OrganizationAgent(Base):
    __tablename__ = "organization_agents"
    __table_args__ = (
        UniqueConstraint("organization_id", "wazuh_agent_id", name="uq_org_agent"),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    wazuh_agent_id = Column(String(50), nullable=False)
    agent_name = Column(String(255), nullable=False)
    agent_type = Column(String(20), nullable=False, default=AgentType.WORKSTATION)
    os_platform = Column(String(100), nullable=True)
    os_version = Column(String(100), nullable=True)
    ip_address = Column(String(45), nullable=True)
    status = Column(String(50), nullable=True)
    last_seen = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    organization = relationship("Organization", back_populates="agents")


class AlertBlacklist(Base):
    __tablename__ = "alert_blacklists"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    rule_id = Column(String(50), nullable=False)
    reason = Column(Text, nullable=True)
    blacklisted_by_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    organization = relationship("Organization", back_populates="alert_blacklists")

    __table_args__ = (
        UniqueConstraint("organization_id", "rule_id", name="uq_org_rule_blacklist"),
    )


class OrganizationCertificate(Base):
    __tablename__ = "organization_certificates"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    certificate = Column(Text, nullable=False)
    private_key = Column(Text, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    organization = relationship("Organization", back_populates="certificates")


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash = Column(String(255), nullable=False, unique=True, index=True)
    expires_at = Column(DateTime, nullable=False)
    is_used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    actor_id = Column(UUID(as_uuid=True), nullable=True)
    actor_email = Column(String(255), nullable=True)
    actor_role = Column(String(50), nullable=True)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(60), nullable=True)
    resource_id = Column(String(255), nullable=True)
    detail = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    title = Column(String(500), nullable=False)
    severity = Column(String(20), nullable=False, index=True)   # critical|high|medium
    status = Column(String(30), nullable=False, default="open", index=True)
    rule_id = Column(String(20), nullable=False, index=True)
    rule_description = Column(String(500), nullable=True)
    category = Column(String(100), nullable=True)
    agent_id = Column(String(50), nullable=True)
    agent_name = Column(String(255), nullable=True)
    alert_id = Column(String(255), unique=True, nullable=True)
    alert_timestamp = Column(DateTime, nullable=True)
    alert_data = Column(Text, nullable=True)
    mitre_ids = Column(String(500), nullable=True)
    analysis_steps = Column(Text, nullable=True)
    assigned_to = Column(UUID(as_uuid=True), nullable=True)
    notes = Column(Text, nullable=True)
    analysis_verdict = Column(String(20), nullable=True, index=True)   # threat|false_positive|benign|pending
    analysis_confidence = Column(Integer, nullable=True)
    analysis_reasoning = Column(Text, nullable=True)
    analysis_method = Column(String(10), nullable=True)                # llm|static|triage
    analysis_iterations = Column(Integer, nullable=True)
    # Structured L1 report — populated by the agentic analysis pipeline
    l1_threat_type      = Column(String(100), nullable=True)   # brute_force|credential_theft|...
    l1_kill_chain_phase = Column(String(100), nullable=True)   # initial_access|execution|...
    l1_affected_assets  = Column(Text, nullable=True)          # JSON array
    l1_indicators       = Column(Text, nullable=True)          # JSON array of IOC strings
    l1_immediate_actions = Column(Text, nullable=True)         # JSON array of action strings
    l1_escalate_to_l2   = Column(Boolean, nullable=True, default=False)
    l1_summary          = Column(Text, nullable=True)          # structured narrative paragraph
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    resolved_at = Column(DateTime, nullable=True)


class IntegrationConfig(Base):
    __tablename__ = "integration_configs"
    __table_args__ = (
        # Per-org uniqueness (NULL org = system-level config, handled by partial index below)
        UniqueConstraint("organization_id", "type", name="uq_org_integration_type"),
        # Ensure only one system-level config per type (org_id IS NULL)
        Index("uq_system_integration_type", "type", unique=True,
              postgresql_where=Column("organization_id").is_(None)),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # NULL organization_id = system-level config (owned by SUPER_ADMIN, used as global fallback)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True)
    type = Column(String(60), nullable=False)
    display_name = Column(String(100), nullable=False)
    config_encrypted = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    last_tested_at = Column(DateTime, nullable=True)
    test_status = Column(String(20), nullable=True)
    test_error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    organization = relationship("Organization", back_populates="integrations")
