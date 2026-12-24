"""Sayanox Framework - Core package."""

from core.backup import create_encrypted_backup, restore_encrypted_backup
from core.dry_run import DryRunReport, analyze_command_dry_run
from core.knowledge_base import KBDocument, KBSearchHit, LocalKnowledgeBase
from core.llm_benchmark import BenchmarkResult, run_local_llm_benchmark
from core.power_manager import GovernorAssessment, PowerGovernor, PowerProfile, load_power_profile
from core.pre_commit_guard import PreCommitReport, install_git_pre_commit_hook, run_pre_commit_guard
from core.regex_explainer import RegexExplainResult, explain_regex_pattern
