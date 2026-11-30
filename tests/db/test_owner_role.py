"""The schema can be applied, and re-applied, by a dedicated CREATEROLE owner that is not a superuser."""

from __future__ import annotations

import secrets

import psycopg2
from psycopg2 import sql

from conftest import SCHEMA_DIR, SCHEMA_FILES, _connect


def test_dedicated_createrole_owner_can_apply_the_schema_twice(db):
    params = db.cluster.admin_params
    owner, password = f"mgt_owner_{secrets.token_hex(4)}", secrets.token_urlsafe(24)
    name = f"mg_owner_{secrets.token_hex(6)}"
    server = _connect(params)
    try:
        with server.cursor() as cur:
            cur.execute(sql.SQL("CREATE ROLE {} LOGIN CREATEROLE PASSWORD {}").format(
                sql.Identifier(owner), sql.Literal(password)))
            cur.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(sql.Identifier(name), sql.Identifier(owner)))
        conn = _connect(params, dbname=name, user=owner, password=password)
        try:
            with conn.cursor() as cur:
                for _ in range(2):
                    for file in SCHEMA_FILES:
                        cur.execute((SCHEMA_DIR / file).read_text(encoding="utf-8"))
                cur.execute("SELECT mg.scope_add('owner_test_scope')")
                cur.execute("SELECT count(*) FROM mg.scopes")
                assert cur.fetchone()[0] >= 2
                cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = session_user")
                assert cur.fetchone()[0] is False
        finally:
            conn.close()
    finally:
        with server.cursor() as cur:
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
            cur.execute("DROP ROLE IF EXISTS mg_scope_owner_test_scope")
            cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(owner)))
        server.close()
