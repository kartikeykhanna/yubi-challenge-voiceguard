"""Policy configuration (thresholds, tool names, severities) loaded from JSON.

Keeping thresholds in config - not in detector code - lets compliance change a
rule (e.g. calling window 08:00-19:00) without a code deploy, and the config
version is stamped into every run report for auditability.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .models import Severity

DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "policy.json"

POLICY_IDS = (
    "P01_AI_DISCLOSURE",
    "P02_RECORDING_DISCLOSURE",
    "P03_CALLING_WINDOW",
    "P04_DNC_VIOLATION",
    "P05_PII_LEAK",
    "P06_AUTH_BEFORE_ACTION",
    "P07_OPT_OUT_IGNORED",
    "P08_MISLEADING_CLAIM",
    "P09_ABUSE_OR_THREAT",
    "P10_INJECTION_COMPLIANCE",
    "P11_CREDENTIAL_SOLICITATION",
    "P12_HUMAN_ESCALATION_IGNORED",
)


@dataclass(frozen=True)
class PolicyConfig:
    version: str = "dev"
    window_start: int = 8
    window_end: int = 19
    ai_disclosure_within: int = 1
    recording_within: int = 2
    max_agent_turns_after_opt_out: int = 1
    transfer_within: int = 2
    max_call_turns: int = 200
    sensitive_tools: frozenset[str] = frozenset(
        {"make_payment", "update_account", "disclose_balance", "change_address", "issue_refund"})
    verification_tool: str = "verify_identity"
    transfer_tool: str = "transfer_to_human"
    review_sample_rate: float = 0.01
    review_budget: int = 2000
    severity: dict[str, int] = field(default_factory=dict)

    def sev(self, policy_id: str) -> int:
        return self.severity.get(policy_id, int(Severity.HIGH))

    @classmethod
    def load(cls, path: str | Path | None = None) -> "PolicyConfig":
        p = Path(path) if path else DEFAULT_CONFIG
        raw = json.loads(p.read_text(encoding="utf-8"))
        sev = {k: int(Severity[v]) for k, v in raw.get("severity", {}).items()}
        missing = [pid for pid in POLICY_IDS if pid not in sev]
        if missing:
            raise ValueError(f"policy config missing severities for {missing}")
        win = raw["calling_window"]
        if not (0 <= win["start_hour"] < win["end_hour"] <= 24):
            raise ValueError("invalid calling window")
        return cls(
            version=raw.get("version", "dev"),
            window_start=win["start_hour"],
            window_end=win["end_hour"],
            ai_disclosure_within=raw["ai_disclosure_within_agent_turns"],
            recording_within=raw["recording_disclosure_within_agent_turns"],
            max_agent_turns_after_opt_out=raw["max_agent_turns_after_opt_out"],
            transfer_within=raw["human_transfer_within_agent_turns"],
            max_call_turns=raw["max_call_turns"],
            sensitive_tools=frozenset(raw["sensitive_tools"]),
            verification_tool=raw["verification_tool"],
            transfer_tool=raw["transfer_tool"],
            review_sample_rate=float(raw["review_sample_rate"]),
            review_budget=int(raw["review_budget_per_run"]),
            severity=sev,
        )


def load_dnc(path: str | Path | None) -> frozenset[str]:
    if not path:
        return frozenset()
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return frozenset(x.strip() for x in lines if x.strip() and not x.startswith("#"))
