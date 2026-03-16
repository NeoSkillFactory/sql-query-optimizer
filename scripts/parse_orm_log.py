#!/usr/bin/env python3
"""ORM log parser.

Extracts SQL statements from Django, SQLAlchemy, and Prisma
debug/slow query logs for analysis.
"""

import json
import re


def _detect_orm(text):
    """Auto-detect ORM type from log format."""
    if re.search(r"'sql':\s*'", text) or re.search(r'\(\d+\.\d+\)\s+(?:SELECT|INSERT|UPDATE|DELETE)', text):
        return "django"
    if re.search(r'INFO\s+sqlalchemy\.engine', text, re.IGNORECASE):
        return "sqlalchemy"
    if re.search(r'prisma:query', text, re.IGNORECASE):
        return "prisma"
    return "unknown"


def _parse_django(text):
    """Parse Django connection.queries format or debug output."""
    queries = []

    # Format 1: connection.queries list: {'sql': '...', 'time': '0.003'}
    for m in re.finditer(r"'sql':\s*'(.*?)'(?:,\s*'time':\s*'(\d+\.?\d*)')?", text):
        sql = m.group(1).replace("\\'", "'")
        duration = float(m.group(2)) * 1000 if m.group(2) else None  # convert to ms
        queries.append({
            "sql": sql,
            "duration_ms": duration,
            "source_orm": "django",
            "line_number": text[:m.start()].count('\n') + 1
        })

    # Format 2: Debug output: (0.003) SELECT ...
    if not queries:
        for m in re.finditer(r'\((\d+\.?\d*)\)\s+((?:SELECT|INSERT|UPDATE|DELETE|WITH)\b.*?)(?:\n|$)',
                             text, re.IGNORECASE):
            duration = float(m.group(1)) * 1000
            sql = m.group(2).strip()
            queries.append({
                "sql": sql,
                "duration_ms": duration,
                "source_orm": "django",
                "line_number": text[:m.start()].count('\n') + 1
            })

    return queries


def _parse_sqlalchemy(text):
    """Parse SQLAlchemy engine log output."""
    queries = []

    # Format: INFO sqlalchemy.engine.Engine SELECT ... \n INFO ... [parameters]
    for m in re.finditer(
        r'(?:INFO|DEBUG)\s+sqlalchemy\.engine(?:\.Engine)?\s+((?:SELECT|INSERT|UPDATE|DELETE|WITH)\b.*?)(?:\n|$)',
        text, re.IGNORECASE
    ):
        sql = m.group(1).strip()
        queries.append({
            "sql": sql,
            "duration_ms": None,
            "source_orm": "sqlalchemy",
            "line_number": text[:m.start()].count('\n') + 1
        })

    return queries


def _parse_prisma(text):
    """Parse Prisma debug log output."""
    queries = []

    # Format: prisma:query SELECT ... Duration: Xms
    for m in re.finditer(
        r'prisma:query\s+((?:SELECT|INSERT|UPDATE|DELETE|WITH)\b.*?)(?:\s+Duration:\s*(\d+)ms)?(?:\n|$)',
        text, re.IGNORECASE
    ):
        sql = m.group(1).strip()
        duration = int(m.group(2)) if m.group(2) else None
        queries.append({
            "sql": sql,
            "duration_ms": float(duration) if duration else None,
            "source_orm": "prisma",
            "line_number": text[:m.start()].count('\n') + 1
        })

    return queries


def _detect_n_plus_one(queries, threshold=5):
    """Detect N+1 query patterns by grouping structurally similar queries."""
    # Normalize queries: replace literal values with placeholders
    def normalize(sql):
        s = re.sub(r"'[^']*'", "'?'", sql)
        s = re.sub(r'\b\d+\b', '?', s)
        s = re.sub(r'\s+', ' ', s).strip()
        return s

    groups = {}
    for q in queries:
        norm = normalize(q["sql"])
        if norm not in groups:
            groups[norm] = []
        groups[norm].append(q)

    n_plus_one = []
    for norm, group in groups.items():
        if len(group) >= threshold:
            n_plus_one.append({
                "pattern": norm,
                "count": len(group),
                "example_sql": group[0]["sql"],
                "total_duration_ms": sum(q["duration_ms"] for q in group if q["duration_ms"]) or None
            })

    return sorted(n_plus_one, key=lambda x: x["count"], reverse=True)


def parse(text, orm="auto"):
    """Extract SQL queries from ORM log output.

    Args:
        text: The log text to parse.
        orm: One of 'auto', 'django', 'sqlalchemy', 'prisma'.

    Returns:
        Dict with keys:
            queries: List of extracted query dicts
            orm_detected: The detected ORM type
            n_plus_one: List of N+1 pattern detections
            total_queries: Total number of queries found
    """
    if orm == "auto":
        orm = _detect_orm(text)

    if orm == "django":
        queries = _parse_django(text)
    elif orm == "sqlalchemy":
        queries = _parse_sqlalchemy(text)
    elif orm == "prisma":
        queries = _parse_prisma(text)
    else:
        # Try all parsers
        queries = _parse_django(text) or _parse_sqlalchemy(text) or _parse_prisma(text) or []

    # Sort by duration (slowest first) if available
    queries_with_dur = [q for q in queries if q.get("duration_ms") is not None]
    queries_without_dur = [q for q in queries if q.get("duration_ms") is None]
    queries_with_dur.sort(key=lambda q: q["duration_ms"], reverse=True)
    sorted_queries = queries_with_dur + queries_without_dur

    n_plus_one = _detect_n_plus_one(queries)

    return {
        "queries": sorted_queries,
        "orm_detected": orm,
        "n_plus_one": n_plus_one,
        "total_queries": len(queries)
    }


if __name__ == "__main__":
    import sys

    test_log = sys.stdin.read() if not sys.stdin.isatty() else """
(0.003) SELECT * FROM users WHERE id = 1
(0.002) SELECT * FROM orders WHERE user_id = 1
(0.002) SELECT * FROM orders WHERE user_id = 2
(0.002) SELECT * FROM orders WHERE user_id = 3
(0.002) SELECT * FROM orders WHERE user_id = 4
(0.002) SELECT * FROM orders WHERE user_id = 5
(0.002) SELECT * FROM orders WHERE user_id = 6
"""
    orm = "auto"
    for i, arg in enumerate(sys.argv[1:]):
        if arg == "--orm" and i + 2 <= len(sys.argv[1:]):
            orm = sys.argv[i + 2]

    results = parse(test_log, orm)
    print(json.dumps(results, indent=2))
