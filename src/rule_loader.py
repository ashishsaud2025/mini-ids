"""Rule loading and validation for mini-ids.

Parses the YAML rules file (one rule document per ``- name:`` entry) and
validates every rule against a strict schema so that malformed rules fail
at startup with a clear message instead of silently never matching.
"""

import os
import re

import yaml

SUPPORTED_PROTOCOLS = {"tcp", "udp", "icmp"}
SUPPORTED_SEVERITIES = {"low", "medium", "high"}

# Condition grammars supported by the engine. Kept in one place so the
# loader and the engine can never disagree about what is valid.
COUNT_CONDITION_RE = re.compile(r"^count\s*>\s*(\d+)\s+in\s+(\d+)s\s+from\s+same\s+src$")
SIZE_CONDITION_RE = re.compile(r"^payload_len\s*>\s*(\d+)$")


class RuleError(ValueError):
    """Raised when a rule is malformed. Message includes the rule name."""


class RuleLoader:
    """Loads and validates rules from a YAML file.

    The file may contain a single YAML list of rule documents, or several
    YAML documents concatenated with ``---`` (both are common styles).
    """

    def __init__(self, rule_file):
        self.rule_file = rule_file

    def load_rules(self):
        if not os.path.exists(self.rule_file):
            raise FileNotFoundError(f"Rule file not found: {self.rule_file}")

        with open(self.rule_file, encoding="utf-8") as fh:
            try:
                documents = list(yaml.safe_load_all(fh))
            except yaml.YAMLError as exc:
                raise RuleError(f"Malformed YAML in {self.rule_file}: {exc}") from exc

        rules = []
        for doc in documents:
            if doc is None:
                continue  # skip empty documents (e.g. trailing)
            if not isinstance(doc, list):
                raise RuleError(f"Each YAML document must be a list of rules, got {type(doc).__name__}")
            for rule in doc:
                rules.append(self._validate_rule(rule))
        return rules

    # Per-rule validation
    def _validate_rule(self, rule):
        if not isinstance(rule, dict):
            raise RuleError(f"Each rule must be a mapping (dict), got {type(rule).__name__}")

        # name
        name = rule.get("name")
        if not isinstance(name, str) or not name.strip():
            raise RuleError("Rule is missing a non-empty string 'name' field")
        name = name.strip()

        def fail(message):
            raise RuleError(f"[{name}] {message}")

        # protocol
        protocol = rule.get("protocol")
        if protocol not in SUPPORTED_PROTOCOLS:
            fail(f"protocol must be one of {sorted(SUPPORTED_PROTOCOLS)}, got {protocol!r}")

        # severity
        severity = rule.get("severity")
        if severity not in SUPPORTED_SEVERITIES:
            fail(f"severity must be one of {sorted(SUPPORTED_SEVERITIES)}, got {severity!r}")

        # port (optional)
        port = rule.get("port")
        if port is not None:
            if isinstance(port, bool) or not isinstance(port, int):
                fail(f"port must be an integer, got {port!r}")
            if not 1 <= port <= 65535:
                fail(f"port must be in range 1-65535, got {port}")

        # at least one match criterion
        has_condition = "condition" in rule
        has_contains = "payload_contains" in rule
        has_regex = "payload_regex" in rule
        if not (has_condition or has_contains or has_regex):
            fail("rule must define at least one of: condition, payload_contains, payload_regex")

        # payload_contains (optional)
        payload_contains = rule.get("payload_contains")
        if has_contains:
            if not isinstance(payload_contains, list) or not payload_contains:
                fail("payload_contains must be a non-empty list of strings")
            if not all(isinstance(s, str) for s in payload_contains):
                fail("payload_contains entries must be strings")

        # payload_regex (optional)
        payload_regex = rule.get("payload_regex")
        if has_regex:
            if not isinstance(payload_regex, str) or not payload_regex:
                fail("payload_regex must be a non-empty string")
            try:
                re.compile(payload_regex)
            except re.error as exc:
                fail(f"payload_regex is not a valid regular expression: {exc}")

        # condition (optional)
        condition = rule.get("condition")
        if has_condition:
            if not isinstance(condition, str) or not condition.strip():
                fail("condition must be a non-empty string")
            condition = condition.strip()
            if not (COUNT_CONDITION_RE.match(condition) or SIZE_CONDITION_RE.match(condition)):
                fail(
                    "unsupported condition syntax. Supported forms:\n"
                    "  count > N in Ts from same src   (stateful sliding window, N events in T seconds)\n"
                    "  payload_len > N                 (stateless packet-size check)"
                )

        rule = dict(rule)
        rule["name"] = name
        return rule
