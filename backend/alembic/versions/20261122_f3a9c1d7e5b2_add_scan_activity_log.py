"""add the live step log to scans and failure videos to test results

Revision ID: f3a9c1d7e5b2
Revises: e1b5d0c3a8f4
Create Date: 2026-11-22 19:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'f3a9c1d7e5b2'
down_revision: Union[str, None] = 'e1b5d0c3a8f4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('scans', sa.Column('current_step', sa.String(length=300), nullable=True))
    op.add_column('scans', sa.Column('activity', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=True))
    op.add_column('test_results', sa.Column('video_path', sa.String(length=500), nullable=True))


def downgrade() -> None:
    op.drop_column('test_results', 'video_path')
    op.drop_column('scans', 'activity')
    op.drop_column('scans', 'current_step')
