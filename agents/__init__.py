"""Sayanox Framework - Multi-Agent Specialist package."""

from agents.analyst_agent import SecurityAnalystAgent
from agents.coding_agent import (
    CodeIssue,
    CodeReviewResult,
    CodingAgent,
    PatchApplyResult,
    apply_workspace_code_patch,
    resolve_workspace_path,
    review_python_code,
)
from agents.defense_agent import DefenseHardeningAgent
from agents.dependency_agent import DependencyAuditAgent, DependencyItem, SBOMAuditResult, audit_sbom_manifest
from agents.osint_agent import OSINTAgent, classify_ip_metadata, reverse_dns_lookup
from agents.registry import AgentDescriptor, AgentRegistry, route_to_agent_name
from agents.system_agent import SystemHardeningAgent
