from pathlib import Path
from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / '.env')
"""Privileged local recovery tool. Deliver the generated token through a verified channel."""
import os,secrets,hashlib
from datetime import datetime,timedelta,timezone
from sqlalchemy import create_engine,text
url=os.getenv('DATABASE_URL')
if not url: raise SystemExit('Set DATABASE_URL first.')
email=input('Account email: ').strip().lower(); engine=create_engine(url); token=secrets.token_urlsafe(32)
with engine.begin() as c:
    uid=c.execute(text('SELECT id FROM users WHERE lower(email)=lower(:e) AND status<>\'DISABLED\''),{'e':email}).scalar_one_or_none()
    if not uid: raise SystemExit('No matching account.')
    c.execute(text('INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES(:u,:h,:x)'),{'u':uid,'h':hashlib.sha256(token.encode()).hexdigest(),'x':datetime.now(timezone.utc)+timedelta(minutes=30)})
print('Single-use reset token (expires in 30 minutes):')
print(token)
print('Deliver this only through a verified private channel; do not paste it into tickets or chat.')
