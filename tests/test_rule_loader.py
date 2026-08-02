import pytest

from src.rule_loader import RuleError, RuleLoader


def _write_rules(tmp_path, content, filename="rules.yaml"):
    rules_file = tmp_path / filename
    rules_file.write_text(content, encoding="utf-8")
    return str(rules_file)


# Valid rules
def test_load_valid_rules(tmp_path):
    content = """
- name: "Test Rule 1"
  protocol: tcp
  port: 80
  payload_contains: ["test"]
  severity: medium

- name: "Test Rule 2"
  protocol: icmp
  condition: "count > 5 in 10s from same src"
  severity: high

- name: "Test Rule 3"
  protocol: udp
  port: 53
  payload_regex: "evil\\\\.com"
  condition: "payload_len > 512"
  severity: low
"""
    rules = RuleLoader(_write_rules(tmp_path, content)).load_rules()

    assert len(rules) == 3
    assert rules[0]["name"] == "Test Rule 1"
    assert rules[1]["name"] == "Test Rule 2"
    assert rules[2]["name"] == "Test Rule 3"


def test_multiple_yaml_documents_supported(tmp_path):
    content = """\
- name: "Rule A"
  protocol: tcp
  severity: low
  payload_contains: ["a"]
---
- name: "Rule B"
  protocol: udp
  severity: high
  payload_regex: "b"
"""
    rules = RuleLoader(_write_rules(tmp_path, content)).load_rules()
    assert [r["name"] for r in rules] == ["Rule A", "Rule B"]


def test_missing_rule_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        RuleLoader(str(tmp_path / "nope.yaml")).load_rules()


def test_top_level_not_a_list_rejected(tmp_path):
    with pytest.raises(RuleError, match="must be a list"):
        RuleLoader(_write_rules(tmp_path, "name: not_a_list\n")).load_rules()


def test_malformed_yaml_rejected(tmp_path):
    content = "- name: 'bad'\n  protocol: tcp\n  severity: [unclosed\n"
    with pytest.raises(RuleError, match="Malformed YAML"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


# Invalid rules
def test_missing_required_field(tmp_path):
    content = "- protocol: tcp\n  severity: high\n"
    with pytest.raises(RuleError, match="missing a non-empty string 'name'"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_invalid_protocol(tmp_path):
    content = "- name: 'Bad'\n  protocol: arp\n  severity: low\n  payload_contains: ['x']\n"
    with pytest.raises(RuleError, match="protocol must be one of"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_invalid_severity(tmp_path):
    content = "- name: 'Bad'\n  protocol: tcp\n  severity: critical\n  payload_contains: ['x']\n"
    with pytest.raises(RuleError, match="severity must be one of"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_rule_without_match_criteria(tmp_path):
    content = "- name: 'Bad'\n  protocol: tcp\n  severity: low\n"
    with pytest.raises(RuleError, match="at least one of"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_bad_port_type(tmp_path):
    content = "- name: 'Bad'\n  protocol: tcp\n  port: '80'\n  severity: low\n  payload_contains: ['x']\n"
    with pytest.raises(RuleError, match="port must be an integer"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_port_out_of_range(tmp_path):
    content = "- name: 'Bad'\n  protocol: tcp\n  port: 99999\n  severity: low\n  payload_contains: ['x']\n"
    with pytest.raises(RuleError, match="port must be in range"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_payload_contains_not_list(tmp_path):
    content = "- name: 'Bad'\n  protocol: tcp\n  payload_contains: 'USER'\n  severity: low\n"
    with pytest.raises(RuleError, match="payload_contains must be a non-empty list"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_payload_contains_empty_list(tmp_path):
    content = "- name: 'Bad'\n  protocol: tcp\n  payload_contains: []\n  severity: low\n"
    with pytest.raises(RuleError, match="payload_contains must be a non-empty list"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_invalid_regex(tmp_path):
    content = "- name: 'Bad'\n  protocol: tcp\n  payload_regex: '[unclosed'\n  severity: low\n"
    with pytest.raises(RuleError, match="not a valid regular expression"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_unsupported_condition_syntax(tmp_path):
    content = (
        "- name: 'Bad'\n  protocol: tcp\n  condition: 'bytes > 100 in 10s from same src'\n  severity: low\n"
    )
    with pytest.raises(RuleError, match="unsupported condition syntax"):
        RuleLoader(_write_rules(tmp_path, content)).load_rules()


def test_valid_count_and_size_conditions_accepted(tmp_path):
    content = (
        "- name: 'Count Rule'\n"
        "  protocol: tcp\n"
        "  condition: 'count > 3 in 60s from same src'\n"
        "  severity: medium\n"
        "- name: 'Size Rule'\n"
        "  protocol: udp\n"
        "  condition: 'payload_len > 1000'\n"
        "  severity: low\n"
    )
    rules = RuleLoader(_write_rules(tmp_path, content)).load_rules()
    assert len(rules) == 2
