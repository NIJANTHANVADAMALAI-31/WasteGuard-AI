"""Seed permission mappings and demonstration reference data."""
from pathlib import Path
import json
from alembic import op
from sqlalchemy import text
revision='0008_seed_reference_data'
down_revision='0007_phase7'
branch_labels=None
depends_on=None

def upgrade():
    bind=op.get_bind(); root=next(parent for parent in Path(__file__).resolve().parents if (parent/'docs'/'database').exists())
    permissions={
      'ADMIN':['admin:users:read','admin:users:write','admin:locations:read','admin:locations:write','waste:read','reports:read'],
      'SUPERVISOR':['waste:create','waste:read','inspection:create','scan:upload','assessment:create','proposal:create','facility:request','task:read','complaint:read'],
      'GOV_OFFICER':['waste:read','approval:read','approval:decide','evidence:verify','treatment:verify','reports:read'],
      'WORKER':['task:read','task:update','evidence:create','complaint:create'],
      'FACILITY_OFFICER':['facility:request:read','facility:request:decide','task:read','evidence:create','disposal:update']}
    for role,codes in permissions.items():
        for code in codes:
            bind.execute(text('INSERT INTO permissions(code) VALUES(:c) ON CONFLICT(code) DO NOTHING'),{'c':code})
            bind.execute(text('INSERT INTO role_permissions(role_id,permission_id) SELECT r.id,p.id FROM roles r,permissions p WHERE r.code=:r AND p.code=:p ON CONFLICT DO NOTHING'),{'r':role,'p':code})
    bind.execute(text("INSERT INTO locations(type,name) VALUES('STATE','Tamil Nadu') ON CONFLICT(parent_id,name) DO NOTHING"))
    rules=json.loads((root/'docs'/'rules.json').read_text(encoding='utf-8'))
    bind.execute(text("INSERT INTO reference_datasets(version,content) VALUES(:v,CAST(:j AS jsonb)) ON CONFLICT(version) DO NOTHING"),{'v':rules.get('version','demo-1.0'),'j':json.dumps(rules)})

def downgrade():
    raise NotImplementedError('Seed data is retained for auditability; restore a verified backup to roll back.')
