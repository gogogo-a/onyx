"""MCP apps: many MCP servers per integration

Revision ID: e0b16b4fe0cf
Revises: 7ed1733e53b3
Create Date: 2026-12-09 12:00:00.000000

An MCP integration holds one or more mcp_server rows, one for each MCP
endpoint. The rows share the sign-in of the integration. The link moves from
integration.mcp_server_id to mcp_server.integration_id. An MCP app that an
admin adds from the catalog has one row for each product:
integration.mcp_app names the catalog app, mcp_server.product_key names the
product, and mcp_server.enabled turns the product on or off. Each action of an MCP
integration records the server of its tool in integration_action.mcp_server_id.

The upgrade fills mcp_server.integration_id from integration.mcp_server_id,
and integration_action.mcp_server_id from that link. An mcp_server row with no
integration cannot be reached, so the upgrade deletes it. No code writes
mcp_server__user_group: an integration holds its own access. Its rows have no
cascade and would block the delete of an integration, so the upgrade deletes
them.

The whole upgrade runs in with_bounded_lock_wait in the schema's migration
transaction. mcp_server, integration and integration_action hold a few rows
for each MCP server and tool of a tenant. Admin changes and tool syncs write
them, and chat turns read them. The foreign keys are added valid and the
indexes are built plainly, because each check and build reads only these small
tables. Readers and writers of the three tables wait until the schema's
migration transaction commits.
"""

from alembic import op
import sqlalchemy as sa

from onyx.db.engine.migration_lock_wait import with_bounded_lock_wait


# revision identifiers, used by Alembic.
revision = "e0b16b4fe0cf"
down_revision = "7ed1733e53b3"
branch_labels = None
depends_on = None

_SERVER_INTEGRATION_FK = "fk_mcp_server_integration"
_SERVER_INTEGRATION_INDEX = "ix_mcp_server_integration_id"
_SERVER_PRODUCT_UNIQUE = "uq_mcp_server_integration_product"
_ACTION_SERVER_FK = "fk_integration_action_mcp_server"
_ACTION_SERVER_INDEX = "ix_integration_action_mcp_server_id"
_KIND_ROW_CHECK = "ck_integration_kind_row"
_SINGLE_KIND_ROW_CHECK = "ck_integration_single_kind_row"
# An MCP integration has no API kind row, and an API integration has exactly
# one. Old code writes the kind rows during a deploy.
_KIND_ROW_RULE = (
    "CASE WHEN kind = 'mcp' "
    "THEN num_nonnulls(external_app_id, tool_id, api_app_id) = 0 "
    "ELSE num_nonnulls(external_app_id, coalesce(tool_id, api_app_id)) = 1 END"
)


def upgrade() -> None:
    def move_link() -> None:
        op.add_column("mcp_server", sa.Column("integration_id", sa.Integer()))
        op.add_column(
            "mcp_server",
            sa.Column(
                "enabled", sa.Boolean(), nullable=False, server_default=sa.true()
            ),
        )
        op.add_column("mcp_server", sa.Column("product_key", sa.String()))
        op.add_column("integration", sa.Column("mcp_app", sa.String()))
        op.execute(
            "UPDATE mcp_server SET integration_id = integration.id "
            "FROM integration WHERE integration.mcp_server_id = mcp_server.id"
        )
        # The other tables that point at mcp_server lose their rows by cascade.
        op.execute("DELETE FROM mcp_server__user_group")
        op.execute("DELETE FROM mcp_server WHERE integration_id IS NULL")
        op.alter_column("mcp_server", "integration_id", nullable=False)
        op.create_foreign_key(  # migration-design: allow not-valid - mcp_server and integration hold a few admin-written rows per tenant; the check reads their rows in this transaction
            _SERVER_INTEGRATION_FK,
            "mcp_server",
            "integration",
            ["integration_id"],
            ["id"],
            ondelete="CASCADE",
        )
        op.create_index(  # migration-design: allow blocking-index - mcp_server holds a few admin-written rows per tenant; the lock lasts until this schema's migration commits
            _SERVER_INTEGRATION_INDEX, "mcp_server", ["integration_id"]
        )
        op.create_index(  # migration-design: allow blocking-index - mcp_server holds a few admin-written rows per tenant; the lock lasts until this schema's migration commits
            _SERVER_PRODUCT_UNIQUE,
            "mcp_server",
            ["integration_id", "product_key"],
            unique=True,
        )

        op.add_column("integration_action", sa.Column("mcp_server_id", sa.Integer()))
        op.execute(
            "UPDATE integration_action SET mcp_server_id = mcp_server.id "
            "FROM mcp_server "
            "WHERE mcp_server.integration_id = integration_action.integration_id"
        )
        op.create_foreign_key(  # migration-design: allow not-valid - integration_action holds the tools of a tenant's integrations and is written by admin tool syncs; the check reads its rows in this transaction
            _ACTION_SERVER_FK,
            "integration_action",
            "mcp_server",
            ["mcp_server_id"],
            ["id"],
            ondelete="CASCADE",
        )
        op.create_index(  # migration-design: allow blocking-index - integration_action holds the tools of a tenant's integrations and is written by admin tool syncs; the lock lasts until this schema's migration commits
            _ACTION_SERVER_INDEX, "integration_action", ["mcp_server_id"]
        )

        op.drop_constraint(_SINGLE_KIND_ROW_CHECK, "integration", type_="check")
        op.drop_constraint(_KIND_ROW_CHECK, "integration", type_="check")
        op.drop_column("integration", "mcp_server_id")
        op.create_check_constraint(  # migration-design: allow not-valid - integration holds a few admin-written rows per tenant; the check reads its rows in this transaction
            _KIND_ROW_CHECK, "integration", _KIND_ROW_RULE
        )

    with_bounded_lock_wait(
        op.get_bind(), move_link, "Moving the MCP server link to mcp_server"
    )


def downgrade() -> None:
    def restore_link() -> None:
        op.drop_constraint(_KIND_ROW_CHECK, "integration", type_="check")
        op.add_column("integration", sa.Column("mcp_server_id", sa.Integer()))
        # The previous release holds one server for each integration: the
        # first one stays, and the others go with their actions.
        op.execute(
            "DELETE FROM mcp_server s WHERE EXISTS (SELECT 1 FROM mcp_server f "
            "WHERE f.integration_id = s.integration_id AND f.id < s.id)"
        )
        op.execute(
            "UPDATE integration SET mcp_server_id = mcp_server.id FROM mcp_server "
            "WHERE mcp_server.integration_id = integration.id"
        )
        # An app with no product turned on yet has no server, which the
        # previous release cannot hold.
        op.execute(
            "DELETE FROM integration WHERE kind = 'mcp' AND mcp_server_id IS NULL"
        )
        op.create_foreign_key(
            "integration_mcp_server_id_fkey",
            "integration",
            "mcp_server",
            ["mcp_server_id"],
            ["id"],
            ondelete="CASCADE",
        )
        op.create_unique_constraint(
            "integration_mcp_server_id_key", "integration", ["mcp_server_id"]
        )
        op.create_check_constraint(
            _SINGLE_KIND_ROW_CHECK,
            "integration",
            "num_nonnulls(mcp_server_id, external_app_id, "
            "coalesce(tool_id, api_app_id)) = 1",
        )
        op.create_check_constraint(
            _KIND_ROW_CHECK,
            "integration",
            "(kind = 'mcp') = (mcp_server_id IS NOT NULL)",
        )
        op.drop_index(_ACTION_SERVER_INDEX, table_name="integration_action")
        op.drop_constraint(_ACTION_SERVER_FK, "integration_action", type_="foreignkey")
        op.drop_column("integration_action", "mcp_server_id")
        op.drop_index(_SERVER_PRODUCT_UNIQUE, table_name="mcp_server")
        op.drop_index(_SERVER_INTEGRATION_INDEX, table_name="mcp_server")
        op.drop_constraint(_SERVER_INTEGRATION_FK, "mcp_server", type_="foreignkey")
        op.drop_column("mcp_server", "product_key")
        op.drop_column("integration", "mcp_app")
        op.drop_column("mcp_server", "enabled")
        op.drop_column("mcp_server", "integration_id")

    with_bounded_lock_wait(
        op.get_bind(), restore_link, "Moving the MCP server link to integration"
    )
