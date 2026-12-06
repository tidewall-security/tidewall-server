"""Admit the exact Codex native prompt source."""

from alembic import op

revision = "e5c8056fcde3"
down_revision = "b07f38a51d24"
branch_labels = None
depends_on = None

_CLAUDE = "native_profile='claude-code.user-prompt-submit.1' AND agent='claude-code'"
_CODEX = "native_profile='codex-cli.user-prompt-submit.1' AND agent='codex-cli'"
_SOURCES = (
    ("native_prompt_grants", "ck_native_grant_source", _CLAUDE, _CODEX),
    (
        "native_prompt_observations",
        "ck_native_observation_source",
        _CLAUDE + " AND agent_version='2.1.330'",
        _CODEX + " AND agent_version='0.174.0'",
    ),
)


def _replace_checks(connection, *, upgrade: bool) -> None:
    # The migration connection normally has foreign_keys off. With enforcement
    # on, SQLite DROP TABLE could cascade from these parents into decisions.
    if connection.exec_driver_sql("PRAGMA foreign_keys").scalar():
        raise RuntimeError("Native source migration requires SQLite foreign_keys off")
    # SQLite legacy transaction mode does not begin a transaction for DDL.
    if not connection.connection.driver_connection.in_transaction:
        connection.exec_driver_sql("BEGIN")

    for table_name, check_name, claude, codex in _SOURCES:
        ddl = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?", (table_name,)
        ).scalar_one()
        header, separator, body = ddl.partition(" (")
        if not separator or header not in (f"CREATE TABLE {table_name}", f'CREATE TABLE "{table_name}"'):
            raise RuntimeError(f"Unexpected native table definition for {table_name}")

        original = f"CHECK ({claude})"
        expanded = f"CONSTRAINT {check_name} CHECK (({claude}) OR ({codex}))"
        old, new = (original, expanded) if upgrade else (expanded, original)
        if body.count(old) != 1:
            raise RuntimeError(f"Unexpected native source check for {table_name}")

        # SQLite assigns autoindex names in constraint declaration order.
        # Reuse the ordered DDL so reflected sets cannot renumber existing slots.
        indexes = (
            connection.exec_driver_sql(
                "SELECT sql FROM sqlite_schema WHERE type='index' AND tbl_name=? AND sql IS NOT NULL ORDER BY name",
                (table_name,),
            )
            .scalars()
            .all()
        )
        scratch = f"_native_source_{table_name}"
        connection.exec_driver_sql(f'CREATE TABLE "{scratch}" ({body.replace(old, new, 1)}')
        names = (
            connection.exec_driver_sql("SELECT name FROM pragma_table_info(?) ORDER BY cid", (table_name,))
            .scalars()
            .all()
        )
        columns = ", ".join('"' + name.replace('"', '""') + '"' for name in names)
        connection.exec_driver_sql(
            f'INSERT INTO "{scratch}" (rowid, {columns}) SELECT rowid, {columns} FROM "{table_name}"'
        )
        connection.exec_driver_sql(f'DROP TABLE "{table_name}"')
        connection.exec_driver_sql(f'ALTER TABLE "{scratch}" RENAME TO "{table_name}"')
        for index in indexes:
            connection.exec_driver_sql(index)


def upgrade() -> None:
    _replace_checks(op.get_bind(), upgrade=True)


def downgrade() -> None:
    connection = op.get_bind()
    for table_name, _, claude, _ in _SOURCES:
        if connection.exec_driver_sql(f"SELECT 1 FROM {table_name} WHERE NOT ({claude}) LIMIT 1").scalar():
            raise RuntimeError("Codex native prompt records exist. Downgrade requires a Claude-only database.")
    _replace_checks(connection, upgrade=False)
