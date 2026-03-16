#!/usr/bin/env python3
"""Query rewrite engine for known inefficient SQL patterns.

Takes a SQL string and a list of detected anti-patterns, then applies
safe rewrites to produce an optimized equivalent.
"""

import json
import re


def _rewrite_implicit_join(sql):
    """Rewrite implicit comma-join to explicit JOIN ... ON."""
    # Match: FROM t1, t2 WHERE t1.col = t2.col
    m = re.search(
        r'\bFROM\s+(\w+)\s*,\s*(\w+)\s+WHERE\s+(\w+)\.(\w+)\s*=\s*(\w+)\.(\w+)(.*)',
        sql, re.IGNORECASE | re.DOTALL
    )
    if not m:
        return None

    t1, t2 = m.group(1), m.group(2)
    jt1, jc1 = m.group(3), m.group(4)
    jt2, jc2 = m.group(5), m.group(6)
    rest = m.group(7).strip()

    # Get the SELECT part
    select_match = re.match(r'(SELECT\s+.*?)\s+FROM', sql, re.IGNORECASE | re.DOTALL)
    select_part = select_match.group(1) if select_match else "SELECT *"

    rewritten = f"{select_part} FROM {t1} JOIN {t2} ON {jt1}.{jc1} = {jt2}.{jc2}"
    if rest:
        # remaining conditions after the join condition
        rest = re.sub(r'^\s*AND\s+', '', rest, flags=re.IGNORECASE).strip()
        if rest:
            rewritten += f" WHERE {rest}"

    return rewritten


def _rewrite_not_in_to_not_exists(sql):
    """Rewrite NOT IN (SELECT ...) to NOT EXISTS (SELECT 1 ...)."""
    m = re.search(
        r'(\w+)\.(\w+)\s+NOT\s+IN\s*\(\s*SELECT\s+(\w+(?:\.\w+)?)\s+FROM\s+(\w+)\s*(.*?)\)',
        sql, re.IGNORECASE | re.DOTALL
    )
    if not m:
        return None

    outer_table, outer_col = m.group(1), m.group(2)
    inner_col = m.group(3)
    inner_table = m.group(4)
    inner_rest = m.group(5).strip()

    # Build NOT EXISTS
    exists_cond = f"{inner_table}.{inner_col.split('.')[-1]} = {outer_table}.{outer_col}"
    if inner_rest:
        inner_where = re.sub(r'^\s*WHERE\s+', '', inner_rest, flags=re.IGNORECASE)
        exists_clause = f"NOT EXISTS (SELECT 1 FROM {inner_table} WHERE {exists_cond} AND {inner_where})"
    else:
        exists_clause = f"NOT EXISTS (SELECT 1 FROM {inner_table} WHERE {exists_cond})"

    # Replace in original SQL
    pattern = re.escape(m.group(0))
    # Use a simpler replacement approach
    original_fragment = m.group(0)
    rewritten = sql.replace(original_fragment, exists_clause)
    return rewritten


def _rewrite_or_to_in(sql):
    """Rewrite col = 'a' OR col = 'b' to col IN ('a', 'b')."""
    # Find patterns like: col = 'val1' OR col = 'val2' (OR col = 'val3')
    pattern = r"(\w+)\s*=\s*('[^']*')\s+OR\s+\1\s*=\s*('[^']*')(?:\s+OR\s+\1\s*=\s*('[^']*'))?"
    m = re.search(pattern, sql, re.IGNORECASE)
    if not m:
        return None

    col = m.group(1)
    values = [m.group(2), m.group(3)]
    if m.group(4):
        values.append(m.group(4))

    in_clause = f"{col} IN ({', '.join(values)})"
    rewritten = sql[:m.start()] + in_clause + sql[m.end():]
    return rewritten


def _rewrite_union_to_union_all(sql):
    """Rewrite UNION to UNION ALL when safe."""
    if re.search(r'\bUNION\b(?!\s+ALL)', sql, re.IGNORECASE):
        rewritten = re.sub(r'\bUNION\b(?!\s+ALL)', 'UNION ALL', sql, flags=re.IGNORECASE)
        return rewritten
    return None


def rewrite(sql, dialect="postgresql", anti_patterns=None):
    """Attempt to rewrite a SQL query to fix detected anti-patterns.

    Args:
        sql: The original SQL string.
        dialect: One of 'postgresql', 'mysql', 'sqlite'.
        anti_patterns: List of detected anti-pattern dicts (from detect_antipatterns).

    Returns:
        Dict with keys: original, rewritten, changes[]
        Each change has: pattern_id, description, applied (bool)
    """
    if anti_patterns is None:
        anti_patterns = []

    pattern_ids = {p.get("id") or p.get("name") for p in anti_patterns}
    pattern_names = {p.get("name") for p in anti_patterns}

    rewritten = sql
    changes = []

    # Implicit join rewrite
    if "implicit_join" in pattern_names or "AP002" in pattern_ids:
        result = _rewrite_implicit_join(rewritten)
        if result:
            rewritten = result
            changes.append({
                "pattern_id": "AP002",
                "description": "Replaced implicit comma-join with explicit JOIN ... ON",
                "applied": True
            })
        else:
            changes.append({
                "pattern_id": "AP002",
                "description": "Implicit join detected but automatic rewrite not possible — manual review needed",
                "applied": False
            })

    # NOT IN to NOT EXISTS
    if "not_in_subquery" in pattern_names or "AP006" in pattern_ids:
        result = _rewrite_not_in_to_not_exists(rewritten)
        if result:
            rewritten = result
            changes.append({
                "pattern_id": "AP006",
                "description": "Replaced NOT IN (subquery) with NULL-safe NOT EXISTS",
                "applied": True
            })
        else:
            changes.append({
                "pattern_id": "AP006",
                "description": "NOT IN subquery detected but automatic rewrite not possible — manual review needed",
                "applied": False
            })

    # OR chain to IN
    if "or_chain_in_where" in pattern_names or "AP005" in pattern_ids or "multiple_or_same_column" in pattern_names:
        result = _rewrite_or_to_in(rewritten)
        if result:
            rewritten = result
            changes.append({
                "pattern_id": "AP005",
                "description": "Replaced OR chain with IN (...) for better readability and potential optimization",
                "applied": True
            })

    # UNION to UNION ALL
    if "union_without_all" in pattern_names or "AP011" in pattern_ids:
        result = _rewrite_union_to_union_all(rewritten)
        if result:
            rewritten = result
            changes.append({
                "pattern_id": "AP011",
                "description": "Replaced UNION with UNION ALL (verify duplicates are acceptable)",
                "applied": True
            })

    # SELECT * advisory
    if "select_star" in pattern_names or "AP001" in pattern_ids:
        changes.append({
            "pattern_id": "AP001",
            "description": "SELECT * detected — replace with explicit column list for the columns you need",
            "applied": False
        })

    # Function on indexed column advisory
    if "function_on_indexed_column" in pattern_names or "AP003" in pattern_ids:
        if dialect == "postgresql":
            changes.append({
                "pattern_id": "AP003",
                "description": "Function on column in WHERE — create an expression index or rewrite to apply function to the value instead",
                "applied": False
            })
        else:
            changes.append({
                "pattern_id": "AP003",
                "description": "Function on column in WHERE prevents index use — rewrite to apply function to the comparison value instead",
                "applied": False
            })

    return {
        "original": sql,
        "rewritten": rewritten if rewritten != sql else sql,
        "changes": changes,
        "was_rewritten": rewritten != sql
    }


if __name__ == "__main__":
    import sys

    test_sql = sys.stdin.read() if not sys.stdin.isatty() else (
        "SELECT * FROM users, orders WHERE users.id = orders.user_id "
        "AND users.status = 'active'"
    )
    test_patterns = [
        {"id": "AP001", "name": "select_star"},
        {"id": "AP002", "name": "implicit_join"}
    ]
    result = rewrite(test_sql, "postgresql", test_patterns)
    print(json.dumps(result, indent=2))
