---
name: sql-query-optimizer
description: "Detects and optimizes slow SQL queries by analyzing execution plans, suggesting indexes, and rewriting inefficient patterns. Use when: optimize slow sql query, explain analyze output, suggest missing index, rewrite inefficient join, parse orm slow query log."
version: 1.0.0
metadata: {"openclaw": {"emoji": "⚡", "requires": {"bins": ["python3"]}}}
---

# SQL Query Optimizer

Analyzes SQL queries, EXPLAIN plans, and ORM logs to identify performance bottlenecks. Provides concrete index recommendations (DDL), query rewrites, and anti-pattern detection across PostgreSQL, MySQL, and SQLite.

## Usage

```bash
# Analyze a SQL query
echo "SELECT * FROM users WHERE UPPER(email) = 'TEST'" | python3 scripts/analyze.py --format text

# Analyze EXPLAIN output
echo "Seq Scan on users (cost=0.00..1234.00 rows=50000)" | python3 scripts/analyze.py --dialect postgresql

# Analyze ORM logs for N+1 patterns
python3 scripts/analyze.py --input slow.log --mode orm-log --orm django --format json
```

## When to Use / When NOT to Use

| Use when | Do NOT use when |
|----------|-----------------|
| You have a slow SQL query and need optimization suggestions | You need to execute SQL queries against a database |
| You have EXPLAIN output and want to understand bottlenecks | You need schema design or data modeling advice |
| You want to detect N+1 patterns in ORM logs | You need database administration or migration help |
| You need concrete CREATE INDEX DDL statements | You need real-time query monitoring |
| You want to rewrite implicit joins or NOT IN subqueries | You need cross-database query translation |

## Analysis Workflow

1. **Detect dialect** — Identifies PostgreSQL, MySQL, or SQLite from syntax markers
2. **Classify input** — Determines if input is raw SQL, EXPLAIN output, or ORM log
3. **Run analysis** — Anti-pattern detection, index suggestions, query rewrites
4. **Prioritize findings** — Results sorted by severity (critical > warning > info)

## Edge Cases and Limitations

- Dialect auto-detection defaults to PostgreSQL when no markers are found
- Anti-pattern regex matching may produce false positives on complex nested queries
- Query rewrite handles single-level implicit joins; multi-table comma joins may need manual review
- ORM log parsing supports Django debug format `(0.003) SELECT ...`, SQLAlchemy engine logs, and Prisma query logs
- N+1 detection threshold is 5 similar queries (configurable in source)
- EXPLAIN parsing handles text format only, not JSON or YAML EXPLAIN formats
