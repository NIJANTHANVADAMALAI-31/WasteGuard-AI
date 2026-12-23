"""Add encrypted TOTP secret storage."""
from pathlib import Path
from alembic import op
revision = '0007_phase7'
down_revision = '0006_phase6'
branch_labels = None
depends_on = None

def upgrade():
    root=next(parent for parent in Path(__file__).resolve().parents if (parent/'docs'/'database').exists())
    op.get_bind().exec_driver_sql((root/'docs'/'database'/'phase7_mfa.sql').read_text(encoding='utf-8'))

def downgrade():
    raise NotImplementedError('MFA migration is forward-only; restore a verified backup to roll back.')
