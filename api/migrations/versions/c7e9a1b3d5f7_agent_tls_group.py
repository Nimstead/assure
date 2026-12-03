"""the agent's TLS key-exchange group to the server, or why it isn't known (post-quantum links)

Revision ID: c7e9a1b3d5f7
Revises: b4d6f8a0c2e3
Create Date: 2026-12-03 23:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'c7e9a1b3d5f7'
down_revision: str | Sequence[str] | None = 'b4d6f8a0c2e3'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('asset') as b:
        b.add_column(sa.Column('tls_group', sa.String(length=64), nullable=True))
        b.add_column(sa.Column('tls_group_problem', sa.String(length=200), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('asset') as b:
        b.drop_column('tls_group_problem')
        b.drop_column('tls_group')
