#!/usr/bin/env python3
"""EXPLAIN / EXPLAIN ANALYZE output parser.

Parses execution plan output from PostgreSQL, MySQL, and SQLite,
identifies problematic nodes, and generates findings with severity ratings.
"""

import json
import os
import re


def _load_node_info():
    """Load EXPLAIN node descriptions from references/explain_nodes.json."""
    ref_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "references", "explain_nodes.json"
    )
    with open(ref_path, "r", encoding="utf-8") as f:
        return json.load(f)


def _parse_postgresql(text, node_info):
    """Parse PostgreSQL EXPLAIN / EXPLAIN ANALYZE output."""
    findings = []
    pg_nodes = node_info.get("postgresql", {})

    lines = text.strip().split("\n")
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("Planning") or stripped.startswith("Execution"):
            continue

        # Match against known node types by searching for them in the line
        matched_node = None
        table = None
        # Sort node types by length (longest first) to match most specific
        for node_type in sorted(pg_nodes.keys(), key=len, reverse=True):
            if node_type in stripped:
                matched_node = node_type
                # Extract table name from "on <table>"
                table_match = re.search(
                    re.escape(node_type) + r'\s+on\s+(\w+)', stripped
                )
                if table_match:
                    table = table_match.group(1)
                break

        if not matched_node:
            continue

        info = pg_nodes[matched_node]
        severity = info.get("default_severity", "info")

        # Extract cost and row estimates
        cost_match = re.search(r'cost=(\d+\.?\d*)\.\.(\d+\.?\d*)\s+rows=(\d+)', stripped)
        rows = 0
        total_cost = 0
        if cost_match:
            total_cost = float(cost_match.group(2))
            rows = int(cost_match.group(3))

        # Extract actual time if ANALYZE
        actual_match = re.search(r'actual time=(\d+\.?\d*)\.\.(\d+\.?\d*)\s+rows=(\d+)\s+loops=(\d+)',
                                 stripped)
        actual_time = None
        loops = 1
        actual_rows = None
        if actual_match:
            actual_time = float(actual_match.group(2))
            actual_rows = int(actual_match.group(3))
            loops = int(actual_match.group(4))

        # Evaluate severity based on conditions
        severity_if = info.get("severity_if", "")
        if severity_if:
            if "rows >" in severity_if:
                threshold = int(re.search(r'rows > (\d+)', severity_if).group(1))
                check_rows = actual_rows if actual_rows is not None else rows
                if check_rows > threshold:
                    severity = "critical" if severity == "warning" else "warning"
            elif "loops >" in severity_if:
                threshold = int(re.search(r'loops > (\d+)', severity_if).group(1))
                if loops > threshold:
                    severity = "warning"
            elif "external" in severity_if:
                if "external" in stripped.lower():
                    severity = "warning"
            elif "Batches > 1" in severity_if:
                batch_match = re.search(r'Batches:\s*(\d+)', stripped)
                if batch_match and int(batch_match.group(1)) > 1:
                    severity = "warning"

        # Only report problematic nodes
        if severity in ("critical", "warning") or matched_node in ("Seq Scan", "Sort", "Nested Loop"):
            finding = {
                "node_type": matched_node,
                "table": table,
                "description": info["description"],
                "severity": severity,
                "estimated_rows": rows,
                "estimated_cost": total_cost,
                "fix": info.get("fix")
            }
            if actual_time is not None:
                finding["actual_time_ms"] = actual_time
                finding["actual_rows"] = actual_rows
                finding["loops"] = loops
            findings.append(finding)

    return findings


def _parse_mysql(text, node_info):
    """Parse MySQL EXPLAIN output (tabular format)."""
    findings = []
    mysql_nodes = node_info.get("mysql", {})

    lines = text.strip().split("\n")
    # Skip header separators
    data_lines = [l for l in lines if not l.startswith("+") and not l.startswith("*")]

    headers = []
    for line in data_lines:
        if not headers:
            # Parse header row
            parts = [p.strip() for p in line.split("|") if p.strip()]
            if parts and any(h.lower() in ('id', 'select_type', 'table', 'type') for h in parts):
                headers = [h.lower() for h in parts]
                continue
            # Also handle tab-separated
            parts = [p.strip() for p in line.split("\t") if p.strip()]
            if parts and any(h.lower() in ('id', 'select_type', 'table', 'type') for h in parts):
                headers = [h.lower() for h in parts]
                continue
            continue

        # Parse data rows
        parts = [p.strip() for p in line.split("|") if p.strip()]
        if not parts or len(parts) < len(headers):
            parts = [p.strip() for p in line.split("\t")]
        if len(parts) < len(headers):
            continue

        row = dict(zip(headers, parts))
        table = row.get("table", "unknown")
        access_type = row.get("type", "")
        extra = row.get("extra", "")
        key = row.get("key", "")

        # Check access type
        if access_type in mysql_nodes:
            info = mysql_nodes[access_type]
            severity = info.get("severity", "info")
            if severity in ("critical", "warning"):
                findings.append({
                    "node_type": access_type,
                    "table": table,
                    "description": info["description"],
                    "severity": severity,
                    "fix": info.get("fix"),
                    "key_used": key if key and key != "NULL" else None
                })

        # Check Extra column for filesort and temporary
        if extra:
            for check in ("Using filesort", "Using temporary"):
                if check in extra and check in mysql_nodes:
                    info = mysql_nodes[check]
                    findings.append({
                        "node_type": check,
                        "table": table,
                        "description": info["description"],
                        "severity": info.get("severity", "warning"),
                        "fix": info.get("fix")
                    })

    return findings


def _parse_sqlite(text, node_info):
    """Parse SQLite EXPLAIN QUERY PLAN output."""
    findings = []
    sqlite_nodes = node_info.get("sqlite", {})

    lines = text.strip().split("\n")
    for line in lines:
        stripped = line.strip()
        # Remove id/parent/notused prefix columns
        stripped = re.sub(r'^\d+\|?\d*\|?\d*\|?\s*', '', stripped).strip()
        stripped = re.sub(r'^--\s*', '', stripped).strip()

        for node_type, info in sqlite_nodes.items():
            if node_type.upper() in stripped.upper():
                severity = info.get("severity", "info")

                # Extract table name
                table_match = re.search(r'(?:SCAN|SEARCH)\s+TABLE\s+(\w+)', stripped, re.IGNORECASE)
                table = table_match.group(1) if table_match else None

                # Check if using index
                has_index = "USING INDEX" in stripped.upper() or "USING COVERING INDEX" in stripped.upper()

                if node_type == "SCAN TABLE" and not has_index:
                    findings.append({
                        "node_type": node_type,
                        "table": table,
                        "description": info["description"],
                        "severity": severity,
                        "fix": info.get("fix")
                    })
                elif node_type == "USE TEMP B-TREE":
                    findings.append({
                        "node_type": node_type,
                        "table": table,
                        "description": info["description"],
                        "severity": severity,
                        "fix": info.get("fix")
                    })

    return findings


def parse(text, dialect="postgresql"):
    """Parse EXPLAIN output and return findings.

    Args:
        text: The EXPLAIN/EXPLAIN ANALYZE output text.
        dialect: One of 'postgresql', 'mysql', 'sqlite'.

    Returns:
        List of finding dicts with node analysis and severity.
    """
    node_info = _load_node_info()

    if dialect == "postgresql":
        return _parse_postgresql(text, node_info)
    elif dialect == "mysql":
        return _parse_mysql(text, node_info)
    elif dialect == "sqlite":
        return _parse_sqlite(text, node_info)
    else:
        return _parse_postgresql(text, node_info)


if __name__ == "__main__":
    import sys

    test_explain = sys.stdin.read() if not sys.stdin.isatty() else """
Seq Scan on users  (cost=0.00..1234.00 rows=50000 width=100) (actual time=0.010..45.230 rows=50000 loops=1)
  Filter: (status = 'active')
  Rows Removed by Filter: 150000
Planning Time: 0.150 ms
Execution Time: 52.340 ms
"""
    dialect = "postgresql"
    for i, arg in enumerate(sys.argv[1:]):
        if arg == "--dialect" and i + 2 <= len(sys.argv[1:]):
            dialect = sys.argv[i + 2]

    results = parse(test_explain, dialect)
    print(json.dumps(results, indent=2))
