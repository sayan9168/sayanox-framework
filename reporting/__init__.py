"""Sayanox Framework - Reporting & Analysis package."""

from reporting.ci_template import generate_github_actions_workflow, write_github_actions_workflow
from reporting.executive_delta import generate_executive_delta_report
from reporting.terminal_dashboard import render_terminal_dashboard
from reporting.termux_share import build_shareable_report_bundle
