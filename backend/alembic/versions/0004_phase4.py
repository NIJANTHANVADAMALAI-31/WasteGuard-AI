"""Apply original WasteGuard database phase 4."""
from pathlib import Path
from alembic import op
revision = '0004_phase4'
down_revision = '0003_phase3'
branch_labels = None
depends_on = None

def upgrade():
    root=next(parent for parent in Path(__file__).resolve().parents if (parent/'docs'/'database').exists())
    sql=(root/'docs'/'database'/'phase4.sql').read_text(encoding='utf-8')
    op.get_bind().exec_driver_sql(sql)

def downgrade():
    raise NotImplementedError('Regulated workflow data migrations are forward-only; restore a verified backup to roll back.')
