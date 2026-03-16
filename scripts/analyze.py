#!/usr/bin/env python3
"""SQL Query Optimizer — Main analysis entry point.

Accepts SQL queries, EXPLAIN output, or ORM logs and dispatches
to the appropriate analysis modules. Outputs structured JSON or
human-readable text.

Usage:
    echo "SELECT * FROM users" | python3 analyze.py
    python3 analyze.py --input query.sql --dialect postgresql
    python3 analyze.py --input slow.log --mode orm-log --orm django
    python3 analyze.py --help
"""

import argparse
import json
import os
import re
import sys

# Add scripts dir to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import detect_antipatterns
import suggest_indexes
import rewrite_query
import parse_explain
import parse_orm_log


def _detect_dialect(text):
    """Auto-detect SQL dialect from syntax markers."""
    # PostgreSQL markers
    if re.search(r'::\w+', text):  # type cast ::
        return "postgresql"
    if re.search(r'\bRETURNING\b', text, re.IGNORECASE):
        return "postgresql"
    if re.search(r'\bILIKE\b', text, re.IGNORECASE):
        return "postgresql"
    if re.search(r'\b(to_tsvector|to_tsquery|TABLESAMPLE)\b', text, re.IGNORECASE):
        return "postgresql"

    # MySQL markers
    if '`' in text:  # backtick quoting
        return "mysql"
    if re.search(r'\bLIMIT\s+\d+\s*,\s*\d+\b', text):  # LIMIT offset, count
        return "mysql"
    if re.search(r'\bIFNULL\b', text, re.IGNORECASE):
        return "mysql"

    # SQLite markers
    if re.search(r'\bPRAGMA\b', text, re.IGNORECASE):
        return "sqlite"
    if re.search(r'\bAUTOINCREMENT\b', text, re.IGNORECASE):
        return "sqlite"

    return "postgresql"  # default


def _detect_mode(text):
    """Auto-detect input type: sql, explain, or orm-log."""
    upper = text.upper().strip()

    # EXPLAIN output detection
    if re.search(r'\b(Seq Scan|Index Scan|Nested Loop|Hash Join|Merge Join|Bitmap)\b', text):
        return "explain"
    if re.search(r'\bcost=\d', text):
        return "explain"
    if re.search(r'\bEXPLAIN\s+(ANALYZE\s+)?SELECT\b', upper):
        return "explain"
    # MySQL EXPLAIN tabular
    if re.search(r'\bselect_type\b', text, re.IGNORECASE) and re.search(r'\btype\b.*\bkey\b', text, re.IGNORECASE):
        return "explain"
    # SQLite EXPLAIN QUERY PLAN
    if re.search(r'\b(SCAN TABLE|SEARCH TABLE)\b', upper):
        return "explain"

    # ORM log detection
    if re.search(r"'sql':\s*'", text):
        return "orm-log"
    if re.search(r'sqlalchemy\.engine', text, re.IGNORECASE):
        return "orm-log"
    if re.search(r'prisma:query', text, re.IGNORECASE):
        return "orm-log"
    if re.search(r'\(\d+\.\d+\)\s+(?:SELECT|INSERT|UPDATE|DELETE)', text):
        return "orm-log"

    return "sql"


def _analyze_sql(sql, dialect):
    """Full analysis pipeline for raw SQL."""
    findings = detect_antipatterns.detect(sql, dialect)
    indexes = suggest_indexes.suggest(sql, dialect)
    rewrite_result = rewrite_query.rewrite(sql, dialect, findings)

    return {
        "dialect": dialect,
        "input_type": "sql",
        "findings": findings,
        "suggestions": indexes,
        "rewrite": rewrite_result,
        "summary": _build_summary(findings, indexes, rewrite_result)
    }


def _analyze_explain(text, dialect):
    """Analysis pipeline for EXPLAIN output."""
    findings = parse_explain.parse(text, dialect)

    # Generate index suggestions from findings
    index_suggestions = []
    for f in findings:
        if f.get("fix") and f.get("table"):
            index_suggestions.append({
                "table": f["table"],
                "description": f["fix"],
                "severity": f["severity"]
            })

    return {
        "dialect": dialect,
        "input_type": "explain",
        "findings": [
            {
                "id": f"EX{i+1:03d}",
                "name": f["node_type"],
                "severity": f["severity"],
                "category": "execution_plan",
                "description": f["description"],
                "table": f.get("table"),
                "suggestion": f.get("fix"),
                "details": {
                    k: v for k, v in f.items()
                    if k not in ("node_type", "description", "severity", "fix")
                }
            }
            for i, f in enumerate(findings)
        ],
        "suggestions": index_suggestions,
        "summary": _build_explain_summary(findings)
    }


def _analyze_orm_log(text, dialect, orm):
    """Analysis pipeline for ORM logs."""
    log_result = parse_orm_log.parse(text, orm)

    # Analyze individual queries
    query_analyses = []
    for q in log_result["queries"][:20]:  # limit to top 20
        analysis = _analyze_sql(q["sql"], dialect)
        analysis["duration_ms"] = q.get("duration_ms")
        analysis["source_orm"] = q.get("source_orm")
        analysis["line_number"] = q.get("line_number")
        query_analyses.append(analysis)

    return {
        "dialect": dialect,
        "input_type": "orm-log",
        "orm_detected": log_result["orm_detected"],
        "total_queries": log_result["total_queries"],
        "n_plus_one_patterns": log_result["n_plus_one"],
        "query_analyses": query_analyses,
        "summary": _build_orm_summary(log_result, query_analyses)
    }


def _build_summary(findings, indexes, rewrite_result):
    """Build a plain-language summary."""
    critical = sum(1 for f in findings if f["severity"] == "critical")
    warnings = sum(1 for f in findings if f["severity"] == "warning")
    info = sum(1 for f in findings if f["severity"] == "info")

    parts = []
    if critical:
        parts.append(f"{critical} critical issue(s)")
    if warnings:
        parts.append(f"{warnings} warning(s)")
    if info:
        parts.append(f"{info} info finding(s)")

    if not parts:
        return "No performance issues detected."

    summary = f"Found {', '.join(parts)}."
    if indexes:
        summary += f" {len(indexes)} index suggestion(s) available."
    if rewrite_result.get("was_rewritten"):
        summary += " Query rewrite available."

    return summary


def _build_explain_summary(findings):
    """Build summary for EXPLAIN analysis."""
    if not findings:
        return "Execution plan looks efficient. No problematic nodes detected."

    critical = [f for f in findings if f["severity"] == "critical"]
    warnings = [f for f in findings if f["severity"] == "warning"]

    parts = []
    if critical:
        tables = [f["table"] for f in critical if f.get("table")]
        parts.append(f"Critical: {', '.join(set(tables)) or 'detected'} — full scan on large table(s)")
    if warnings:
        parts.append(f"{len(warnings)} warning(s) in execution plan")

    return " | ".join(parts) if parts else "Minor findings in execution plan."


def _build_orm_summary(log_result, query_analyses):
    """Build summary for ORM log analysis."""
    parts = [f"{log_result['total_queries']} queries extracted from {log_result['orm_detected']} log"]

    if log_result["n_plus_one"]:
        for npo in log_result["n_plus_one"]:
            parts.append(f"N+1 pattern: {npo['count']} similar queries detected")

    total_findings = sum(len(qa.get("findings", [])) for qa in query_analyses)
    if total_findings:
        parts.append(f"{total_findings} anti-pattern(s) found across queries")

    return " | ".join(parts)


def _format_text(result):
    """Format analysis result as human-readable text."""
    lines = []
    lines.append(f"=== SQL Query Optimizer Report ===")
    lines.append(f"Dialect: {result.get('dialect', 'unknown')}")
    lines.append(f"Input type: {result.get('input_type', 'unknown')}")
    lines.append(f"Summary: {result.get('summary', '')}")
    lines.append("")

    # Findings
    findings = result.get("findings", [])
    if findings:
        lines.append("--- Findings ---")
        for f in findings:
            severity = f.get("severity", "info").upper()
            lines.append(f"  [{severity}] {f.get('name', 'unknown')}: {f.get('description', '')}")
            if f.get("suggestion"):
                lines.append(f"    Fix: {f['suggestion']}")
        lines.append("")

    # Index suggestions
    suggestions = result.get("suggestions", [])
    if suggestions:
        lines.append("--- Index Suggestions ---")
        for s in suggestions:
            if isinstance(s, dict):
                ddl = s.get("ddl", s.get("description", ""))
                rationale = s.get("rationale", "")
                lines.append(f"  {ddl}")
                if rationale:
                    lines.append(f"    Rationale: {rationale}")
        lines.append("")

    # Rewrite
    rewrite = result.get("rewrite", {})
    if rewrite.get("was_rewritten"):
        lines.append("--- Query Rewrite ---")
        lines.append(f"  Original:  {rewrite.get('original', '')}")
        lines.append(f"  Rewritten: {rewrite.get('rewritten', '')}")
        for c in rewrite.get("changes", []):
            if c.get("applied"):
                lines.append(f"    Change: {c['description']}")
        lines.append("")

    # N+1 patterns (ORM log)
    n_plus_one = result.get("n_plus_one_patterns", [])
    if n_plus_one:
        lines.append("--- N+1 Query Patterns ---")
        for npo in n_plus_one:
            lines.append(f"  {npo['count']}x: {npo['example_sql'][:100]}")
            if npo.get("total_duration_ms"):
                lines.append(f"    Total duration: {npo['total_duration_ms']:.1f}ms")
        lines.append("")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="SQL Query Optimizer — Analyze SQL for performance issues",
        epilog="Examples:\n"
               "  echo 'SELECT * FROM users' | python3 analyze.py\n"
               "  python3 analyze.py --input query.sql --dialect postgresql\n"
               "  python3 analyze.py --input slow.log --mode orm-log --orm django",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--input", "-i", help="Input file path (reads stdin if omitted)")
    parser.add_argument("--dialect", "-d", choices=["postgresql", "mysql", "sqlite"],
                        help="SQL dialect (auto-detected if omitted)")
    parser.add_argument("--mode", "-m", choices=["auto", "sql", "explain", "orm-log"],
                        default="auto", help="Input type (default: auto-detect)")
    parser.add_argument("--orm", choices=["auto", "django", "sqlalchemy", "prisma"],
                        default="auto", help="ORM type for log parsing (default: auto)")
    parser.add_argument("--format", "-f", choices=["json", "text"],
                        default="json", help="Output format (default: json)")

    args = parser.parse_args()

    # Read input
    if args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            text = f.read()
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        parser.print_help()
        sys.exit(0)

    if not text.strip():
        print(json.dumps({"error": "Empty input"}), file=sys.stderr)
        sys.exit(1)

    # Auto-detect dialect and mode
    dialect = args.dialect or _detect_dialect(text)
    mode = args.mode if args.mode != "auto" else _detect_mode(text)

    # Dispatch
    if mode == "explain":
        result = _analyze_explain(text, dialect)
    elif mode == "orm-log":
        result = _analyze_orm_log(text, dialect, args.orm)
    else:
        result = _analyze_sql(text, dialect)

    # Output
    if args.format == "text":
        print(_format_text(result))
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
