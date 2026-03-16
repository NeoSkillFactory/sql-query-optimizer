#!/usr/bin/env python3
"""Index recommendation engine.

Analyzes SQL queries to suggest appropriate indexes based on
WHERE clauses, JOIN conditions, ORDER BY, and GROUP BY columns.
"""

import json
import os
import re


def _load_rules():
    """Load index recommendation rules from references/index_rules.json."""
    ref_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "references", "index_rules.json"
    )
    with open(ref_path, "r", encoding="utf-8") as f:
        return json.load(f)


def _extract_tables(sql):
    """Extract table names from FROM and JOIN clauses."""
    tables = []
    # FROM table
    for m in re.finditer(r'\bFROM\s+(\w+)', sql, re.IGNORECASE):
        tables.append(m.group(1))
    # JOIN table
    for m in re.finditer(r'\bJOIN\s+(\w+)', sql, re.IGNORECASE):
        tables.append(m.group(1))
    return list(dict.fromkeys(tables))  # deduplicate preserving order


def _extract_where_columns(sql):
    """Extract columns used in WHERE clause with their operators."""
    columns = []
    where_match = re.search(r'\bWHERE\s+(.*?)(?:\bGROUP\b|\bORDER\b|\bLIMIT\b|\bHAVING\b|$)',
                            sql, re.IGNORECASE | re.DOTALL)
    if not where_match:
        return columns

    where_clause = where_match.group(1)

    # column = value (equality)
    for m in re.finditer(r'(\w+)\.(\w+)\s*=\s*(?!.*\.\w+)', where_clause, re.IGNORECASE):
        columns.append({"table": m.group(1), "column": m.group(2), "op": "equality"})
    # simple column = value (no table prefix)
    for m in re.finditer(r'(?<!\w\.)(\w+)\s*=\s*(?:[\'"\d]|NULL)', where_clause, re.IGNORECASE):
        columns.append({"table": None, "column": m.group(1), "op": "equality"})
    # range operators
    for m in re.finditer(r'(\w+)\s*(?:>|<|>=|<=|BETWEEN)\s', where_clause, re.IGNORECASE):
        col = m.group(1)
        if col.upper() not in ('AND', 'OR', 'NOT', 'SELECT', 'FROM', 'WHERE'):
            columns.append({"table": None, "column": col, "op": "range"})
    # IN (...)
    for m in re.finditer(r'(\w+)\s+IN\s*\(', where_clause, re.IGNORECASE):
        col = m.group(1)
        if col.upper() not in ('NOT',):
            columns.append({"table": None, "column": col, "op": "equality"})
    # Function wrapping column
    for m in re.finditer(r'(UPPER|LOWER|TRIM|DATE|YEAR)\s*\(\s*(\w+)\s*\)', where_clause, re.IGNORECASE):
        columns.append({"table": None, "column": m.group(2), "op": "expression", "func": m.group(1)})

    return columns


def _extract_join_columns(sql):
    """Extract columns used in JOIN ON conditions."""
    columns = []
    for m in re.finditer(r'\bJOIN\s+(\w+)\s+(?:\w+\s+)?ON\s+(\w+)\.(\w+)\s*=\s*(\w+)\.(\w+)',
                         sql, re.IGNORECASE):
        join_table = m.group(1)
        # Index on the join table's column
        t1, c1 = m.group(2), m.group(3)
        t2, c2 = m.group(4), m.group(5)
        if t2.lower() == join_table.lower():
            columns.append({"table": t2, "column": c2, "op": "join"})
        elif t1.lower() == join_table.lower():
            columns.append({"table": t1, "column": c1, "op": "join"})
        else:
            columns.append({"table": t2, "column": c2, "op": "join"})
    return columns


def _extract_orderby_columns(sql):
    """Extract columns from ORDER BY clause."""
    columns = []
    order_match = re.search(r'\bORDER\s+BY\s+(.*?)(?:\bLIMIT\b|$)', sql, re.IGNORECASE | re.DOTALL)
    if not order_match:
        return columns
    order_clause = order_match.group(1)
    for m in re.finditer(r'(\w+)(?:\s+(?:ASC|DESC))?', order_clause, re.IGNORECASE):
        col = m.group(1)
        if col.upper() not in ('ASC', 'DESC', 'NULLS', 'FIRST', 'LAST'):
            columns.append({"table": None, "column": col, "op": "order_by"})
    return columns


def _extract_groupby_columns(sql):
    """Extract columns from GROUP BY clause."""
    columns = []
    group_match = re.search(r'\bGROUP\s+BY\s+(.*?)(?:\bHAVING\b|\bORDER\b|\bLIMIT\b|$)',
                            sql, re.IGNORECASE | re.DOTALL)
    if not group_match:
        return columns
    group_clause = group_match.group(1)
    for m in re.finditer(r'(\w+)', group_clause):
        col = m.group(1)
        if col.upper() not in ('ASC', 'DESC'):
            columns.append({"table": None, "column": col, "op": "group_by"})
    return columns


def suggest(sql, dialect="postgresql"):
    """Generate index suggestions for a SQL query.

    Args:
        sql: The SQL string to analyze.
        dialect: One of 'postgresql', 'mysql', 'sqlite'.

    Returns:
        List of suggestion dicts with keys:
            table, columns, type, ddl, rationale, estimated_impact
    """
    rules = _load_rules().get(dialect, {})
    tables = _extract_tables(sql)
    primary_table = tables[0] if tables else "table_name"

    where_cols = _extract_where_columns(sql)
    join_cols = _extract_join_columns(sql)
    orderby_cols = _extract_orderby_columns(sql)
    groupby_cols = _extract_groupby_columns(sql)

    suggestions = []
    seen = set()

    # Index for WHERE equality columns
    for wc in where_cols:
        table = wc["table"] or primary_table
        col = wc["column"]
        key = (table, col)
        if key in seen:
            continue
        seen.add(key)

        if wc["op"] == "expression":
            func = wc.get("func", "LOWER")
            if dialect == "postgresql":
                rule = rules.get("expression_in_where", {})
                ddl = f"CREATE INDEX idx_{table}_{col}_{func.lower()} ON {table} ({func}({col}));"
                suggestions.append({
                    "table": table,
                    "columns": [f"{func}({col})"],
                    "type": "expression_index",
                    "ddl": ddl,
                    "rationale": f"WHERE {func}({col}) prevents normal index use; expression index enables index scan",
                    "estimated_impact": "high"
                })
            else:
                suggestions.append({
                    "table": table,
                    "columns": [col],
                    "type": "btree",
                    "ddl": f"CREATE INDEX idx_{table}_{col} ON {table} ({col});",
                    "rationale": f"Function {func}({col}) in WHERE prevents index use; consider rewriting the query to avoid wrapping the column",
                    "estimated_impact": "high"
                })
        elif wc["op"] == "equality":
            ddl = f"CREATE INDEX idx_{table}_{col} ON {table} ({col});"
            suggestions.append({
                "table": table,
                "columns": [col],
                "type": "btree",
                "ddl": ddl,
                "rationale": f"Equality filter on {table}.{col} benefits from B-tree index",
                "estimated_impact": "high"
            })
        elif wc["op"] == "range":
            ddl = f"CREATE INDEX idx_{table}_{col} ON {table} ({col});"
            suggestions.append({
                "table": table,
                "columns": [col],
                "type": "btree",
                "ddl": ddl,
                "rationale": f"Range filter on {table}.{col} benefits from B-tree index",
                "estimated_impact": "medium"
            })

    # Index for JOIN columns
    for jc in join_cols:
        table = jc["table"] or primary_table
        col = jc["column"]
        key = (table, col)
        if key in seen:
            continue
        seen.add(key)

        ddl = f"CREATE INDEX idx_{table}_{col} ON {table} ({col});"
        suggestions.append({
            "table": table,
            "columns": [col],
            "type": "btree",
            "ddl": ddl,
            "rationale": f"JOIN on {table}.{col} benefits from index for nested loop lookups",
            "estimated_impact": "high"
        })

    # Index for ORDER BY (lower priority)
    for oc in orderby_cols:
        table = oc["table"] or primary_table
        col = oc["column"]
        key = (table, col)
        if key in seen:
            continue
        seen.add(key)

        ddl = f"CREATE INDEX idx_{table}_{col} ON {table} ({col});"
        suggestions.append({
            "table": table,
            "columns": [col],
            "type": "btree",
            "ddl": ddl,
            "rationale": f"ORDER BY {col} can use index to avoid sort operation",
            "estimated_impact": "low"
        })

    # Composite index opportunity: WHERE equality + ORDER BY
    eq_cols = [wc["column"] for wc in where_cols if wc["op"] == "equality"]
    ob_cols = [oc["column"] for oc in orderby_cols]
    if eq_cols and ob_cols:
        composite_cols = eq_cols + [c for c in ob_cols if c not in eq_cols]
        if len(composite_cols) > 1:
            cols_str = ", ".join(composite_cols)
            cols_name = "_".join(composite_cols)
            ddl = f"CREATE INDEX idx_{primary_table}_{cols_name} ON {primary_table} ({cols_str});"
            suggestions.append({
                "table": primary_table,
                "columns": composite_cols,
                "type": "btree",
                "ddl": ddl,
                "rationale": f"Composite index on ({cols_str}) covers both WHERE filter and ORDER BY, enabling index-only scan",
                "estimated_impact": "high"
            })

    return suggestions


if __name__ == "__main__":
    import sys

    test_sql = sys.stdin.read() if not sys.stdin.isatty() else (
        "SELECT name, email FROM users JOIN orders ON users.id = orders.user_id "
        "WHERE users.status = 'active' AND orders.created_at > '2024-01-01' "
        "ORDER BY orders.created_at DESC LIMIT 100"
    )
    dialect = "postgresql"
    for i, arg in enumerate(sys.argv[1:]):
        if arg == "--dialect" and i + 2 <= len(sys.argv[1:]):
            dialect = sys.argv[i + 2]

    results = suggest(test_sql, dialect)
    print(json.dumps(results, indent=2))
