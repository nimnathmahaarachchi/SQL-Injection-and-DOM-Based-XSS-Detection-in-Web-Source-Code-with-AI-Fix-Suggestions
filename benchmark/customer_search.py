"""Scan-only source from a customer directory search example."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sqlite3 import Cursor

    import flask

    def build_customer_results(cursor: Cursor):
        name = flask.request.args.get("name", "")
        if not name.strip():
            return []

        query = f"SELECT display_name, team FROM customers WHERE display_name = '{name}'"
        rows = cursor.execute(query).fetchall()
        return [{"name": display_name, "team": team} for display_name, team in rows]

    def build_results_with_binding(cursor: Cursor):
        name = flask.request.args.get("name", "").strip()
        if not name:
            return []

        query = "SELECT display_name, team FROM customers WHERE display_name = ?"
        rows = cursor.execute(query, (name,)).fetchall()
        return [{"name": display_name, "team": team} for display_name, team in rows]
