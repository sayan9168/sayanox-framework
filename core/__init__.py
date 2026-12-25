"""Sayanox Framework - Core package."""

from core.backup import create_encrypted_backup, restore_encrypted_backup
from core.code_snapshots import create_code_snapshot, list_code_snapshots, rollback_code_snapshot
from core.config_validator import ConfigValidationResult, validate_config_file
from core.dry_run import DryRunReport, analyze_command_dry_run
from core.knowledge_base import KBDocument, KBSearchHit, LocalKnowledgeBase
from core.llm_benchmark import BenchmarkResult, run_local_llm_benchmark
from core.power_manager import GovernorAssessment, PowerGovernor, PowerProfile, load_power_profile
from core.pre_commit_guard import PreCommitReport, install_git_pre_commit_hook, run_pre_commit_guard
from core.quick_check import run_phone_quick_check
from core.regex_explainer import RegexExplainResult, explain_regex_pattern
from core.termux_alias import build_sayanox_alias_line, install_termux_alias
from core.universal_search import search_everywhere_locally
from core.work_mode import CommandExecResult, is_work_mode_active, run_safe_command, try_execute_direct_work_mission
