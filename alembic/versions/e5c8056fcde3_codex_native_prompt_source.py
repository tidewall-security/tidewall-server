"""Admit the exact Codex native prompt source."""

import sqlalchemy as sa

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
        table = sa.Table(table_name, sa.MetaData(), autoload_with=connection)
        source = next(
            check
            for check in table.constraints
            if isinstance(check, sa.CheckConstraint)
            and (str(check.sqltext) == claude if upgrade else check.name == check_name)
        )
        # Explicit reflection preserves the other unnamed CHECK constraints.
        table.constraints.remove(source)
        table.append_constraint(
            sa.CheckConstraint(f"({claude}) OR ({codex})", name=check_name) if upgrade else sa.CheckConstraint(claude)
        )
        with op.batch_alter_table(table_name, copy_from=table, recreate="always"):
            pass


def upgrade() -> None:
    _replace_checks(op.get_bind(), upgrade=True)


def downgrade() -> None:
    connection = op.get_bind()
    for table_name, _, claude, _ in _SOURCES:
        if connection.exec_driver_sql(f"SELECT 1 FROM {table_name} WHERE NOT ({claude}) LIMIT 1").scalar():
            raise RuntimeError("Codex native prompt records exist. Downgrade requires a Claude-only database.")
    _replace_checks(connection, upgrade=False)
