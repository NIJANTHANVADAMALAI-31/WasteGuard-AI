from pathlib import Path
from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / '.env')
import getpass, os, sys, base64, secrets, hashlib
from argon2 import PasswordHasher
from sqlalchemy import create_engine, text
from cryptography.fernet import Fernet
url=os.getenv('DATABASE_URL')
if not url: raise SystemExit('Set DATABASE_URL before running this command.')
email=input('Admin email: ').strip().lower(); name=input('Admin full name: ').strip(); password=getpass.getpass('Password (12+ chars): ')
if len(password)<12: raise SystemExit('Password must be at least 12 characters.')
engine=create_engine(url); ph=PasswordHasher(); secret=base64.b32encode(secrets.token_bytes(20)).decode().rstrip('='); signing=os.getenv('TOKEN_SIGNING_KEY','development-only-change-this-key-before-deployment'); cipher=Fernet(base64.urlsafe_b64encode(hashlib.sha256((signing+':wasteguard-mfa').encode()).digest()))
with engine.begin() as c:
    uid=c.execute(text("INSERT INTO users(email,full_name,password_hash,mfa_required,mfa_secret_enc) VALUES(:e,:n,:p,true,:m) RETURNING id"),{'e':email,'n':name,'p':ph.hash(password),'m':cipher.encrypt(secret.encode()).decode()}).scalar_one()
    c.execute(text("INSERT INTO user_roles(user_id,role_id) SELECT :u,id FROM roles WHERE code='ADMIN'"),{'u':uid})
print('Admin account created:',uid)
print('Add this authenticator entry now (keep it private):')
print(f'otpauth://totp/WasteGuard%20AI:{email}?secret={secret}&issuer=WasteGuard%20AI&algorithm=SHA1&digits=6&period=30')
print('Enter the current six-digit authenticator code at login.')
