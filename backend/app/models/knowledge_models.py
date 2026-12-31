"""
Knowledge DB models — Cyguru proprietary data.

These tables live in cyguru_knowledge, NOT in the per-organisation cyguru DB.
They define Cyguru's triage intelligence and are seeded automatically on startup.
"""
import uuid
from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID

from app.knowledge_database import KnowledgeBase


class RulePlaybook(KnowledgeBase):
    """
    Per-rule analyst playbook — analyst response steps, MITRE mappings, metadata.
    Stored in the knowledge DB so it travels with every Cyguru deployment and
    will later be editable via the Cyguru cloud admin panel.
    """
    __tablename__ = "rule_playbook"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    rule_id = Column(String(20), unique=True, nullable=False, index=True)
    description = Column(String(500), nullable=False)
    severity = Column(String(20), nullable=False)       # critical|high|medium
    category = Column(String(100), nullable=False)
    mitre_ids = Column(String(500), nullable=True)      # comma-separated T-IDs
    steps = Column(Text, nullable=False)                # JSON array of strings

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class RuleTriageConfig(KnowledgeBase):
    """
    Per-rule triage configuration — stored in the knowledge DB so it transfers
    between client deployments and will later be served from the Cyguru cloud API.

    Conditions JSON schema:
      {
        "external_ip_is_threat": true,
        "target_privileged_user_is_threat": true,
        "privileged_users": ["root", "admin", ...]
      }
    """
    __tablename__ = "rule_triage_config"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    rule_id = Column(String(20), unique=True, nullable=False, index=True)

    bypass_llm = Column(Boolean, nullable=False, default=False)
    override_verdict = Column(String(20), nullable=True)        # threat | false_positive

    min_fp_confidence = Column(Integer, nullable=False, default=85)
    min_iterations = Column(Integer, nullable=False, default=1)

    conditions = Column(Text, nullable=True)                    # JSON string
    escalation_note = Column(Text, nullable=True)
    priority = Column(String(5), nullable=True)                 # P1 | P2 | P3

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class VulnerabilityDefinition(KnowledgeBase):
    """
    Curated CVE database — Cyguru-maintained list of impactful vulnerabilities
    with enriched context and remediation guidance.
    """
    __tablename__ = "vulnerability_definition"

    id               = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cve_id           = Column(String(30),  unique=True, nullable=False, index=True)
    title            = Column(String(200), nullable=False)
    description      = Column(Text,        nullable=False)
    severity         = Column(String(20),  nullable=False)   # Critical|High|Medium
    cvss_score       = Column(Float,       nullable=True)
    affected_packages = Column(Text,       nullable=True)    # JSON: [{"name":"log4j","max_version":"2.14.1","fixed_version":"2.15.0"}]
    why_it_matters   = Column(Text,        nullable=False)
    remediation      = Column(Text,        nullable=False)
    tags             = Column(String(300), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class SCACheckDefinition(KnowledgeBase):
    """
    Curated SCA check guidance — keyword-matched against Wazuh SCA check titles.
    """
    __tablename__ = "sca_check_definition"

    id               = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title_keywords   = Column(String(500), nullable=False, unique=True, index=True)
    display_title    = Column(String(200), nullable=False)
    category         = Column(String(100), nullable=False)
    severity         = Column(String(20),  nullable=False)   # critical|high|medium|low
    why_it_matters   = Column(Text,        nullable=False)
    remediation      = Column(Text,        nullable=False)
    compliance_frameworks = Column(String(500), nullable=True)
    tags             = Column(String(300), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class InvestigationTemplate(KnowledgeBase):
    """
    Per-rule-group L1 investigation guidance injected into the agentic LLM prompt.

    Each template defines the standard SOC thinking for a class of Wazuh rule groups:
    what questions to answer, what constitutes a real threat vs. a false positive,
    what tools to call, and when to escalate to L2.
    """
    __tablename__ = "investigation_template"

    id                   = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    rule_group           = Column(String(100), unique=True, nullable=False, index=True)
    display_name         = Column(String(200), nullable=False)
    threat_description   = Column(Text, nullable=False)        # what this group covers
    kill_chain_phase     = Column(String(100), nullable=True)  # typical MITRE kill chain phase
    # JSON arrays stored as text
    investigation_questions = Column(Text, nullable=False)     # ["Q1", "Q2", ...]
    threat_indicators       = Column(Text, nullable=False)     # what makes it a real threat
    benign_indicators       = Column(Text, nullable=False)     # what makes it a false positive
    required_tool_calls     = Column(Text, nullable=True)      # ["get_related_alerts", ...]
    threat_types            = Column(Text, nullable=True)      # ["brute_force", "cred_stuffing", ...]
    escalation_criteria     = Column(Text, nullable=True)      # when to escalate to L2

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)
