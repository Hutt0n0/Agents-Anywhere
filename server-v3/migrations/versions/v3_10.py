"""Add users.token_version so issued access tokens can be revoked globally.

Revision ID: v3_10
Revises: v3_9
Create Date: 2026-12-15
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "v3_10"
down_revision = "v3_9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "users" not in inspector.get_table_names():
        return
    cols = {col["name"] for col in inspector.get_columns("users")}
    if "token_version" not in cols:
        # Existing rows start at 0, which matches the implicit `ver` of every access token minted
        # before this migration (tokens carrying no `ver` claim are read as version 0). They
        # therefore keep working until `AA_CONTROL_ACCESS_TOKEN_TTL` expires, or until the user
        # signs out of all devices / an admin disables the account.
        op.add_column(
            "users",
            sa.Column(
                "token_version",
                sa.Integer(),
                nullable=False,
                server_default="0",
            ),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "users" not in inspector.get_table_names():
        return
    cols = {col["name"] for col in inspector.get_columns("users")}
    if "token_version" in cols:
        op.drop_column("users", "token_version")
