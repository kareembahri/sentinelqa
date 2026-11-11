"""add display name to users (shown on reports instead of the email)

Revision ID: a7f3c2d91e40
Revises: d122843327e1
Create Date: 2026-11-11 22:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'a7f3c2d91e40'
down_revision: Union[str, None] = 'd122843327e1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('users', sa.Column('display_name', sa.String(length=100), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'display_name')
