"""Default-deny policy engine. Effects: allow | deny | approval."""
from dataclasses import dataclass

import yaml


@dataclass(frozen=True)
class Decision:
    effect: str
    reason: str


class PolicyEngine:
    def __init__(self, rules: dict):
        self.rules = rules or {}

    @classmethod
    def from_file(cls, path: str) -> "PolicyEngine":
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f))

    def has_agent(self, agent: str) -> bool:
        return agent in self.rules.get("agents", {})

    def evaluate(self, agent: str, tool: str, args: dict, spent_today: float = 0.0) -> Decision:
        agent_rules = self.rules.get("agents", {}).get(agent)
        if agent_rules is None:
            return Decision("deny", f"unknown agent '{agent}'")
        rule = next((r for r in agent_rules.get("allow", []) if r.get("tool") == tool), None)
        if rule is None:
            return Decision("deny", f"'{tool}' is not permitted for {agent}")
        try:
            amount = float(args.get("amount", 0))
        except (TypeError, ValueError):
            return Decision("deny", "amount must be a number")
        if "max_amount" in rule and amount > rule["max_amount"]:
            return Decision("deny", f"amount {amount:g} exceeds per-call limit {rule['max_amount']}")
        if "daily_limit" in rule and spent_today + amount > rule["daily_limit"]:
            return Decision("deny", f"daily limit {rule['daily_limit']} would be exceeded")
        if rule.get("approval") == "required":
            return Decision("approval", f"'{tool}' always needs human approval")
        if "approval_above" in rule and amount > rule["approval_above"]:
            return Decision("approval", f"amount {amount:g} is above auto-approve limit {rule['approval_above']}")
        return Decision("allow", "permitted by policy")
