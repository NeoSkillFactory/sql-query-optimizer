#!/usr/bin/env python3
"""Static SQL anti-pattern detection engine.

Scans SQL strings against a catalog of known performance anti-patterns
and returns findings with severity ratings and fix suggestions.
"""

import json
import os
import re


def _load_patterns():
    """Load anti-pattern definitions from references/anti_patterns.json."""
    ref_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "references", "anti_patterns.json"
    )
    with open(ref_path, "r", encoding="utf-8") as f:
        return json.load(f)


def _normalize_sql(sql):
    """Normalize SQL for pattern matching: collapse whitespace, strip comments."""
    # Remove single-line comments
    sql = re.sub(r'--[^\n]*', '', sql)
    # Remove multi-line comments
    sql = re.sub(r'/\*.*?\*/', '', sql, flags=re.DOTALL)
    # Collapse whitespace
    sql = re.sub(r'\s+', ' ', sql).strip()
    return sql


def detect(sql, dialect="postgresql"):
    """Detect anti-patterns in a SQL string.

    Args:
        sql: The SQL string to analyze.
        dialect: One of 'postgresql', 'mysql', 'sqlite'.

    Returns:
        List of finding dicts with keys:
            id, name, severity, category, description, suggestion, fix_template
    """
    patterns = _load_patterns()
    normalized = _normalize_sql(sql)
    upper_sql = normalized.upper()
    findings = []

    for pattern in patterns:
        # Skip patterns not applicable to this dialect
        if dialect not in pattern.get("dialects", []):
            continue

        detection = pattern.get("detection", {})
        if detection.get("type") != "regex":
            continue

        regex = detection.get("pattern", "")
        if not regex:
            continue

        try:
            if re.search(regex, normalized, re.IGNORECASE):
                findings.append({
                    "id": pattern["id"],
                    "name": pattern["name"],
                    "severity": pattern["severity"],
                    "category": pattern["category"],
                    "description": pattern["description"],
                    "suggestion": pattern["suggestion"],
                    "fix_template": pattern.get("fix_template", "")
                })
        except re.error:
            continue

    # Sort by severity: critical > warning > info
    severity_order = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 3))

    return findings


if __name__ == "__main__":
    import sys

    test_sql = sys.stdin.read() if not sys.stdin.isatty() else (
        "SELECT * FROM users, orders WHERE users.id = orders.user_id "
        "AND UPPER(email) = 'TEST@EXAMPLE.COM'"
    )
    dialect = "postgresql"
    for i, arg in enumerate(sys.argv[1:]):
        if arg == "--dialect" and i + 2 <= len(sys.argv[1:]):
            dialect = sys.argv[i + 2]

    results = detect(test_sql, dialect)
    print(json.dumps(results, indent=2))
