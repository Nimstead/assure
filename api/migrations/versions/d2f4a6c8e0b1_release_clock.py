"""the vendor's facts about each finding's fix, and every dated feed read once more (DECISIONS 193)

Revision ID: d2f4a6c8e0b1
Revises: c7e9a1b3d5f7
Create Date: 2026-12-17 13:00:00.000000

"""
from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'd2f4a6c8e0b1'
down_revision: str | Sequence[str] | None = 'c7e9a1b3d5f7'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# rows no feed compares by `modified`, or whose feed keeps its own state: left as they are
NOT_REREAD = ('State', 'EOL', 'Exploit', 'WinApp', 'MacApp', 'Apple', 'WinDriver', 'OUI')


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('finding') as b:
        b.add_column(sa.Column('released', sa.Date(), nullable=True))
        b.add_column(sa.Column('fix_seen', sa.DateTime(), nullable=True))
        b.add_column(sa.Column('vendor_severity', sa.String(length=20), nullable=True))
    # a finding that holds a fix has held it since it was first seen, as far as anyone knows. Recorded, so a fix that
    # drops out of a feed and returns can't pass for one arriving and start the 14 days again (DECISIONS 201)
    op.execute(sa.text("UPDATE finding SET fix_seen = first_seen WHERE fixed_version IS NOT NULL AND fixed_version != ''"))
    op.add_column('advisory', sa.Column('fix_seen', sa.DateTime(), nullable=True))  # no table rewrite: the table holds millions of rows
    advisory = sa.table('advisory', sa.column('id', sa.String), sa.column('ecosystem', sa.String), sa.column('package', sa.String),
                        sa.column('modified', sa.String), sa.column('record', sa.JSON), sa.column('fix_seen', sa.DateTime))
    # the day this server first held each fix (DECISIONS 202). Rows their feed reads again take theirs then; the apps'
    # rows are read again only when NVD changes the CVE, so they take this moment: no fix here is newer than it
    op.execute(advisory.update().where(advisory.c.ecosystem.in_(('WinApp', 'MacApp')))
               .values(fix_seen=datetime.now(UTC).replace(tzinfo=None)))
    # OSV rows gain `published` and `related`, Microsoft's the CVE's own date and severity, only when their feed writes
    # them again: a blank `modified` never equals the feed's, so the next update rewrites each once. Microsoft's older
    # months, read for apps only, are remembered in their own state row, which goes for the same reason
    op.execute(advisory.update().where(advisory.c.ecosystem.not_in(NOT_REREAD)).values(modified=''))
    op.execute(advisory.delete().where(advisory.c.id == 'MSRC-APPS-STATE'))
    # findings resolved before this upgrade are never matched again: the next feed update fills theirs once, then removes this
    op.bulk_insert(advisory, [{'id': 'RELEASE-BACKFILL', 'ecosystem': 'State', 'package': 'release-clock', 'modified': '', 'record': {}}])


def downgrade() -> None:
    """Downgrade schema."""
    op.execute(sa.text("DELETE FROM advisory WHERE id = 'RELEASE-BACKFILL'"))
    with op.batch_alter_table('advisory') as b:
        b.drop_column('fix_seen')
    with op.batch_alter_table('finding') as b:
        b.drop_column('vendor_severity')
        b.drop_column('fix_seen')
        b.drop_column('released')
