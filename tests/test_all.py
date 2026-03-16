#!/usr/bin/env python3
"""Comprehensive tests for sql-query-optimizer."""

import json
import os
import subprocess
import sys
import unittest

# Add scripts dir to path
SCRIPTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
sys.path.insert(0, SCRIPTS_DIR)

import detect_antipatterns
import suggest_indexes
import rewrite_query
import parse_explain
import parse_orm_log

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestDetectAntipatterns(unittest.TestCase):
    def test_select_star(self):
        findings = detect_antipatterns.detect("SELECT * FROM users", "postgresql")
        names = [f["name"] for f in findings]
        self.assertIn("select_star", names)

    def test_implicit_join(self):
        findings = detect_antipatterns.detect(
            "SELECT * FROM users, orders WHERE users.id = orders.user_id", "postgresql"
        )
        names = [f["name"] for f in findings]
        self.assertIn("implicit_join", names)

    def test_function_on_column(self):
        findings = detect_antipatterns.detect(
            "SELECT id FROM users WHERE UPPER(email) = 'TEST'", "postgresql"
        )
        names = [f["name"] for f in findings]
        self.assertIn("function_on_indexed_column", names)
        critical = [f for f in findings if f["name"] == "function_on_indexed_column"]
        self.assertEqual(critical[0]["severity"], "critical")

    def test_leading_wildcard_like(self):
        findings = detect_antipatterns.detect(
            "SELECT id FROM users WHERE name LIKE '%smith'", "postgresql"
        )
        names = [f["name"] for f in findings]
        self.assertIn("leading_wildcard_like", names)

    def test_not_in_subquery(self):
        findings = detect_antipatterns.detect(
            "SELECT id FROM users WHERE id NOT IN (SELECT user_id FROM blocked)", "postgresql"
        )
        names = [f["name"] for f in findings]
        self.assertIn("not_in_subquery", names)

    def test_or_chain(self):
        findings = detect_antipatterns.detect(
            "SELECT id FROM users WHERE status = 'a' OR status = 'b' OR status = 'c'", "postgresql"
        )
        names = [f["name"] for f in findings]
        self.assertIn("or_chain_in_where", names)

    def test_clean_query_no_critical(self):
        findings = detect_antipatterns.detect(
            "SELECT id, name FROM users WHERE status = 'active' LIMIT 10", "postgresql"
        )
        critical = [f for f in findings if f["severity"] == "critical"]
        self.assertEqual(len(critical), 0)

    def test_mysql_order_by_rand(self):
        findings = detect_antipatterns.detect(
            "SELECT * FROM users ORDER BY RAND() LIMIT 1", "mysql"
        )
        names = [f["name"] for f in findings]
        self.assertIn("order_by_rand", names)

    def test_dialect_filter(self):
        # order_by_rand is MySQL-only
        findings = detect_antipatterns.detect(
            "SELECT * FROM users ORDER BY RAND() LIMIT 1", "postgresql"
        )
        names = [f["name"] for f in findings]
        self.assertNotIn("order_by_rand", names)

    def test_severity_ordering(self):
        findings = detect_antipatterns.detect(
            "SELECT * FROM users, orders WHERE UPPER(email) = 'X'", "postgresql"
        )
        if len(findings) > 1:
            severities = [f["severity"] for f in findings]
            order = {"critical": 0, "warning": 1, "info": 2}
            values = [order.get(s, 3) for s in severities]
            self.assertEqual(values, sorted(values))

    def test_empty_query(self):
        findings = detect_antipatterns.detect("", "postgresql")
        self.assertIsInstance(findings, list)

    def test_comment_stripping(self):
        sql = "SELECT * FROM users -- this is a comment\nWHERE id = 1"
        findings = detect_antipatterns.detect(sql, "postgresql")
        self.assertIsInstance(findings, list)


class TestSuggestIndexes(unittest.TestCase):
    def test_where_equality(self):
        suggestions = suggest_indexes.suggest(
            "SELECT id FROM users WHERE email = 'test@example.com'", "postgresql"
        )
        self.assertTrue(any("email" in s["ddl"] for s in suggestions))

    def test_expression_index_postgresql(self):
        suggestions = suggest_indexes.suggest(
            "SELECT id FROM users WHERE UPPER(email) = 'TEST'", "postgresql"
        )
        expr_idx = [s for s in suggestions if s["type"] == "expression_index"]
        self.assertTrue(len(expr_idx) > 0)
        self.assertIn("UPPER", expr_idx[0]["ddl"])

    def test_join_column(self):
        suggestions = suggest_indexes.suggest(
            "SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id", "postgresql"
        )
        self.assertTrue(any("user_id" in s["ddl"] for s in suggestions))

    def test_order_by(self):
        suggestions = suggest_indexes.suggest(
            "SELECT id FROM users ORDER BY created_at DESC LIMIT 10", "postgresql"
        )
        self.assertTrue(any("created_at" in s["ddl"] for s in suggestions))

    def test_range_filter(self):
        suggestions = suggest_indexes.suggest(
            "SELECT id FROM users WHERE age > 18", "postgresql"
        )
        self.assertTrue(any("age" in s["ddl"] for s in suggestions))

    def test_no_suggestions_for_simple(self):
        suggestions = suggest_indexes.suggest("SELECT 1", "postgresql")
        self.assertIsInstance(suggestions, list)

    def test_composite_index(self):
        suggestions = suggest_indexes.suggest(
            "SELECT id FROM users WHERE status = 'active' ORDER BY created_at", "postgresql"
        )
        composite = [s for s in suggestions if len(s.get("columns", [])) > 1]
        self.assertTrue(len(composite) > 0)


class TestRewriteQuery(unittest.TestCase):
    def test_implicit_join_rewrite(self):
        patterns = [{"id": "AP002", "name": "implicit_join"}]
        result = rewrite_query.rewrite(
            "SELECT * FROM users, orders WHERE users.id = orders.user_id AND users.status = 'active'",
            "postgresql", patterns
        )
        self.assertTrue(result["was_rewritten"])
        self.assertIn("JOIN", result["rewritten"])
        self.assertNotIn(",", result["rewritten"].split("FROM")[1].split("JOIN")[0])

    def test_not_in_to_not_exists(self):
        patterns = [{"id": "AP006", "name": "not_in_subquery"}]
        result = rewrite_query.rewrite(
            "SELECT id FROM users WHERE users.id NOT IN (SELECT user_id FROM blocked)",
            "postgresql", patterns
        )
        self.assertTrue(result["was_rewritten"])
        self.assertIn("NOT EXISTS", result["rewritten"])

    def test_or_to_in(self):
        patterns = [{"id": "AP005", "name": "or_chain_in_where"}]
        result = rewrite_query.rewrite(
            "SELECT id FROM users WHERE status = 'a' OR status = 'b' OR status = 'c'",
            "postgresql", patterns
        )
        self.assertTrue(result["was_rewritten"])
        self.assertIn("IN", result["rewritten"])

    def test_no_rewrite_without_patterns(self):
        result = rewrite_query.rewrite("SELECT id FROM users", "postgresql", [])
        self.assertFalse(result["was_rewritten"])
        self.assertEqual(result["original"], result["rewritten"])

    def test_advisory_for_select_star(self):
        patterns = [{"id": "AP001", "name": "select_star"}]
        result = rewrite_query.rewrite("SELECT * FROM users", "postgresql", patterns)
        self.assertFalse(result["was_rewritten"])
        change_descs = [c["description"] for c in result["changes"]]
        self.assertTrue(any("SELECT *" in d for d in change_descs))


class TestParseExplain(unittest.TestCase):
    def test_postgresql_seq_scan(self):
        explain = "Seq Scan on users  (cost=0.00..1234.00 rows=50000 width=100)"
        findings = parse_explain.parse(explain, "postgresql")
        self.assertTrue(len(findings) > 0)
        self.assertEqual(findings[0]["node_type"], "Seq Scan")
        self.assertEqual(findings[0]["table"], "users")

    def test_postgresql_seq_scan_critical_on_large(self):
        explain = "Seq Scan on users  (cost=0.00..1234.00 rows=50000 width=100) (actual time=0.010..45.230 rows=50000 loops=1)"
        findings = parse_explain.parse(explain, "postgresql")
        self.assertTrue(len(findings) > 0)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_postgresql_index_scan_not_reported(self):
        explain = "Index Scan using idx_users_email on users  (cost=0.00..8.00 rows=1 width=100)"
        findings = parse_explain.parse(explain, "postgresql")
        # Index scans are info-level, not reported as problematic
        critical_or_warn = [f for f in findings if f["severity"] in ("critical", "warning")]
        self.assertEqual(len(critical_or_warn), 0)

    def test_sqlite_scan_table(self):
        explain = "SCAN TABLE users"
        findings = parse_explain.parse(explain, "sqlite")
        self.assertTrue(len(findings) > 0)
        self.assertEqual(findings[0]["table"], "users")

    def test_empty_explain(self):
        findings = parse_explain.parse("", "postgresql")
        self.assertEqual(findings, [])

    def test_planning_execution_lines_skipped(self):
        explain = "Planning Time: 0.150 ms\nExecution Time: 52.340 ms"
        findings = parse_explain.parse(explain, "postgresql")
        self.assertEqual(findings, [])


class TestParseOrmLog(unittest.TestCase):
    def test_django_debug_format(self):
        log = "(0.003) SELECT * FROM users WHERE id = 1\n(0.002) SELECT * FROM orders WHERE user_id = 1"
        result = parse_orm_log.parse(log, "django")
        self.assertEqual(result["total_queries"], 2)
        self.assertEqual(result["orm_detected"], "django")

    def test_n_plus_one_detection(self):
        lines = ["(0.002) SELECT * FROM orders WHERE user_id = %d" % i for i in range(1, 8)]
        log = "\n".join(lines)
        result = parse_orm_log.parse(log, "django")
        self.assertTrue(len(result["n_plus_one"]) > 0)
        self.assertGreaterEqual(result["n_plus_one"][0]["count"], 5)

    def test_auto_detect_django(self):
        log = "(0.003) SELECT * FROM users WHERE id = 1"
        result = parse_orm_log.parse(log, "auto")
        self.assertEqual(result["orm_detected"], "django")

    def test_auto_detect_sqlalchemy(self):
        log = "INFO sqlalchemy.engine.Engine SELECT * FROM users"
        result = parse_orm_log.parse(log, "auto")
        self.assertEqual(result["orm_detected"], "sqlalchemy")

    def test_auto_detect_prisma(self):
        log = "prisma:query SELECT * FROM users Duration: 5ms"
        result = parse_orm_log.parse(log, "auto")
        self.assertEqual(result["orm_detected"], "prisma")
        self.assertEqual(result["queries"][0]["duration_ms"], 5.0)

    def test_empty_log(self):
        result = parse_orm_log.parse("", "auto")
        self.assertEqual(result["total_queries"], 0)
        self.assertEqual(result["n_plus_one"], [])

    def test_queries_sorted_by_duration(self):
        log = "(0.001) SELECT 1\n(0.010) SELECT 2\n(0.005) SELECT 3"
        result = parse_orm_log.parse(log, "django")
        durations = [q["duration_ms"] for q in result["queries"] if q["duration_ms"]]
        self.assertEqual(durations, sorted(durations, reverse=True))


class TestCLI(unittest.TestCase):
    def _run(self, input_text, args=None):
        cmd = [sys.executable, os.path.join(SCRIPTS_DIR, "analyze.py")]
        if args:
            cmd.extend(args)
        proc = subprocess.run(cmd, input=input_text, capture_output=True, text=True, cwd=SKILL_DIR)
        return proc

    def test_json_output(self):
        proc = self._run("SELECT * FROM users")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["dialect"], "postgresql")
        self.assertIn("findings", data)

    def test_text_output(self):
        proc = self._run("SELECT * FROM users", ["--format", "text"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("SQL Query Optimizer Report", proc.stdout)

    def test_dialect_flag(self):
        proc = self._run("SELECT * FROM users", ["--dialect", "mysql"])
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["dialect"], "mysql")

    def test_help_flag(self):
        proc = self._run("", ["--help"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("SQL Query Optimizer", proc.stdout)

    def test_empty_input(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS_DIR, "analyze.py")],
            input="", capture_output=True, text=True, cwd=SKILL_DIR
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_explain_auto_detect(self):
        explain = "Seq Scan on users  (cost=0.00..1234.00 rows=50000 width=100)"
        proc = self._run(explain)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["input_type"], "explain")

    def test_orm_mode_flag(self):
        log = "(0.003) SELECT * FROM users WHERE id = 1"
        proc = self._run(log, ["--mode", "orm-log", "--orm", "django"])
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["input_type"], "orm-log")

    def test_input_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sql", delete=False) as f:
            f.write("SELECT * FROM users WHERE id = 1")
            f.flush()
            proc = self._run("", ["--input", f.name])
        os.unlink(f.name)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["input_type"], "sql")


class TestDialectDetection(unittest.TestCase):
    def _detect(self, sql):
        # Access the internal function via module
        import importlib
        mod = importlib.import_module("analyze")
        return mod._detect_dialect(sql)

    def test_postgresql_cast(self):
        self.assertEqual(self._detect("SELECT id::text FROM users"), "postgresql")

    def test_postgresql_ilike(self):
        self.assertEqual(self._detect("SELECT * FROM users WHERE name ILIKE '%test%'"), "postgresql")

    def test_mysql_backtick(self):
        self.assertEqual(self._detect("SELECT * FROM `users`"), "mysql")

    def test_sqlite_pragma(self):
        self.assertEqual(self._detect("PRAGMA table_info(users)"), "sqlite")

    def test_default_postgresql(self):
        self.assertEqual(self._detect("SELECT 1"), "postgresql")


if __name__ == "__main__":
    unittest.main()
