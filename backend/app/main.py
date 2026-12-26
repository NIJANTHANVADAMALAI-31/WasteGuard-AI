from __future__ import annotations
import hashlib, hmac, json, os, secrets, uuid, csv, io, re
from datetime import datetime, date, timedelta, timezone
from pathlib import Path
from typing import Any
from fastapi import FastAPI, Depends, HTTPException, Request, Response, UploadFile, File, Form, Header
from fastapi.responses import FileResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from dotenv import load_dotenv
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import base64, struct, time
from cryptography.fernet import Fernet, InvalidToken

ROOT = Path(__file__).resolve().parents[1]
APP_ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
DATA_DIR = Path(os.getenv('WASTEGUARD_STORAGE', str(ROOT / 'private_storage')))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DATABASE_URL = os.getenv('DATABASE_URL', 'postgresql+psycopg://wasteguard:wasteguard_dev_only@127.0.0.1:5432/wasteguard')
SECRET = os.getenv('TOKEN_SIGNING_KEY', 'development-only-change-this-key-before-deployment')
FRONTEND_ORIGIN = os.getenv('FRONTEND_ORIGIN', 'http://127.0.0.1:5173')
ACCESS_MINUTES = 15
REFRESH_DAYS = 7
MAX_UPLOAD = 10 * 1024 * 1024
LOGIN_FAILURES: dict[str,list[float]] = {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, future=True)
ph = PasswordHasher()
bearer = HTTPBearer(auto_error=False)
app = FastAPI(title='WasteGuard AI API', version='1.0.0', docs_url='/api/v1/docs', redoc_url='/api/v1/redoc', openapi_url='/api/v1/openapi.json')
app.add_middleware(CORSMiddleware, allow_origins=[FRONTEND_ORIGIN], allow_credentials=True, allow_methods=['*'], allow_headers=['Authorization','Content-Type','X-CSRF-Token','Idempotency-Key'])
@app.middleware('http')
async def correlation_id(request: Request, call_next):
    cid=request.headers.get('X-Correlation-ID') or str(uuid.uuid4()); request.state.correlation_id=cid
    response=await call_next(request); response.headers['X-Correlation-ID']=cid; return response
@app.exception_handler(HTTPException)
async def http_error(request:Request,exc:HTTPException):
    code={400:'BAD_REQUEST',401:'UNAUTHENTICATED',403:'FORBIDDEN',404:'NOT_FOUND',409:'CONFLICT',413:'UPLOAD_TOO_LARGE',415:'UNSUPPORTED_MEDIA_TYPE',422:'VALIDATION_FAILED',429:'RATE_LIMITED',503:'SERVICE_UNAVAILABLE'}.get(exc.status_code,'REQUEST_FAILED')
    return JSONResponse(status_code=exc.status_code,content={'error':{'code':code,'message':str(exc.detail),'fields':{},'correlation_id':getattr(request.state,'correlation_id',str(uuid.uuid4()))}})
@app.exception_handler(RequestValidationError)
async def validation_error(request:Request,exc:RequestValidationError):
    fields={'.'.join(str(v) for v in e['loc']):e['msg'] for e in exc.errors()}
    return JSONResponse(status_code=422,content={'error':{'code':'VALIDATION_FAILED','message':'Check the submitted fields','fields':fields,'correlation_id':getattr(request.state,'correlation_id',str(uuid.uuid4()))}})

class LoginIn(BaseModel): email: EmailStr; password: str = Field(min_length=1, max_length=256); role: str | None = None; totp_code: str | None = None
class UserCreate(BaseModel): email: EmailStr; full_name: str = Field(min_length=2,max_length=160); phone: str | None=None; password: str=Field(min_length=12,max_length=256); roles: list[str]=['SUPERVISOR']; location_ids: list[str]=[]; preferred_language: str='en'; department_id: str | None=None
class UserUpdate(BaseModel): full_name: str | None=None; phone: str | None=None; status: str | None=None; preferred_language: str | None=None; location_ids: list[str] | None=None; roles: list[str] | None=None
class LocationIn(BaseModel): name: str; type: str; parent_id: str | None=None
class WasteIn(BaseModel): location_id: str; factory_name: str | None=None; site_address: str; latitude: float | None=None; longitude: float | None=None; gps_accuracy_m: float | None=None; discovered_at: datetime; description: str; capture_method: str='MANUAL'; is_emergency: bool=False
class InspectionIn(BaseModel): waste_id: str; inspected_at: datetime; notes: str | None=None
class SampleIn(BaseModel): sample_ref: str
class ProposalIn(BaseModel): waste_id: str; assessment_version_id: str; method_code: str; treatment_location: str; justification: str
class DecisionIn(BaseModel): decision: str; reason: str
class FacilityDecision(BaseModel): status: str; reason: str | None=None
class TaskUpdate(BaseModel): status: str; note: str | None=None
class GenericNote(BaseModel): note: str


def db():
    with engine.connect() as c:
        yield c

def q(conn, sql, **params): return conn.execute(text(sql), params)
def one(conn, sql, **params):
    row=q(conn,sql,**params).mappings().first(); return dict(row) if row else None
def rows(conn, sql, **params): return [dict(x) for x in q(conn,sql,**params).mappings().all()]
def audit(conn, actor, role, action, typ, oid=None, detail=None, ip=None):
    q(conn,"INSERT INTO audit_logs(actor_id,role_code,action,object_type,object_id,detail,ip) VALUES(:a,:r,:ac,:t,:o,CAST(:d AS jsonb),CAST(:ip AS inet))",a=actor,r=role,ac=action, t=typ,o=str(oid) if oid else None,d=json.dumps(detail or {}),ip=ip)
def encode_token(payload: dict):
    import base64
    body=json.dumps(payload,separators=(',',':')).encode(); b=base64.urlsafe_b64encode(body).decode().rstrip('='); sig=hmac.new(SECRET.encode(),b.encode(),hashlib.sha256).hexdigest(); return b+'.'+sig
def decode_token(token: str):
    import base64
    try:
        b,s=token.split('.',1); expected=hmac.new(SECRET.encode(),b.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(s,expected): raise ValueError()
        p=json.loads(base64.urlsafe_b64decode(b+'='*(-len(b)%4)))
        if p['exp'] < datetime.now(timezone.utc).timestamp(): raise ValueError()
        return p
    except Exception: raise HTTPException(401,'Invalid or expired access token')
def new_access(user_id, role): return encode_token({'sub':str(user_id),'role':role,'exp':(datetime.now(timezone.utc)+timedelta(minutes=ACCESS_MINUTES)).timestamp(),'jti':str(uuid.uuid4())})
def csrf_value(): return secrets.token_urlsafe(32)
def mfa_cipher(): return Fernet(base64.urlsafe_b64encode(hashlib.sha256((SECRET+':wasteguard-mfa').encode()).digest()))
def totp(secret: str, at: int | None=None):
    key=base64.b32decode(secret.upper()+'='*((8-len(secret)%8)%8)); counter=int((at or datetime.now(timezone.utc).timestamp())//30); digest=hmac.new(key,struct.pack('>Q',counter),hashlib.sha1).digest(); off=digest[-1]&15; code=(struct.unpack('>I',digest[off:off+4])[0]&0x7fffffff)%1000000; return f'{code:06d}'
def verify_totp(secret: str, supplied: str):
    if not supplied or not supplied.isdigit() or len(supplied)!=6: return False
    now=int(datetime.now(timezone.utc).timestamp())
    return any(hmac.compare_digest(totp(secret,now+delta),supplied) for delta in (-30,0,30))
def public_user(conn, uid):
    u=one(conn,"SELECT id,email,full_name,phone,preferred_language,status,department_id FROM users WHERE id=:id",id=uid)
    if not u: return None
    u['roles']=[x['code'] for x in rows(conn,"SELECT r.code FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=:id ORDER BY r.code",id=uid)]
    u['location_ids']=[str(x['location_id']) for x in rows(conn,"SELECT location_id FROM user_locations WHERE user_id=:id",id=uid)]
    u['id']=str(u['id']); return u

def current_user(creds: HTTPAuthorizationCredentials | None=Depends(bearer), conn=Depends(db)):
    if not creds: raise HTTPException(401,'Authentication required')
    p=decode_token(creds.credentials); u=one(conn,"SELECT id,email,full_name,status FROM users WHERE id=:id",id=p['sub'])
    if not u or u['status']!='ACTIVE': raise HTTPException(401,'Account is disabled or unavailable')
    role=p['role']; exists=one(conn,"SELECT 1 AS ok FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=:id AND r.code=:role",id=p['sub'],role=role)
    if not exists: raise HTTPException(403,'Role is not assigned to this user')
    return {'id':str(u['id']),'email':u['email'],'full_name':u['full_name'],'role':role}
def require(*roles):
    def dep(u=Depends(current_user)):
        if u['role'] not in roles: raise HTTPException(403,'Insufficient role')
        return u
    return dep
def scoped_waste(conn, uid, role, waste_id):
    w=one(conn,"SELECT w.*,wl.location_id,wl.factory_name,wl.site_address,wl.latitude,wl.longitude FROM waste_lots w JOIN waste_locations wl ON wl.waste_id=w.id WHERE w.id=:id",id=waste_id)
    if not w: raise HTTPException(404,'Waste record not found')
    if role not in ('ADMIN',):
        if role=='FACILITY_OFFICER':
            ok=one(conn,"SELECT 1 FROM facility_requests fr JOIN facility_users fu ON fu.facility_id=fr.facility_id WHERE fr.waste_id=:w AND fu.user_id=:u",w=waste_id,u=uid)
        elif role=='WORKER':
            ok=one(conn,"SELECT 1 FROM tasks t JOIN task_assignments ta ON ta.task_id=t.id WHERE t.waste_id=:w AND ta.worker_id=:u AND ta.released_at IS NULL",w=waste_id,u=uid)
        else: ok=one(conn,"SELECT 1 FROM user_locations WHERE user_id=:u AND location_id=:l",u=uid,l=w['location_id'])
        if not ok: raise HTTPException(404,'Waste record not found')
    return w

def paginate(conn, sql, count_sql, params, page, page_size):
    total=one(conn,count_sql,**params)['n']; data=rows(conn,sql,**params,limit=page_size,offset=(page-1)*page_size); return {'items':data,'page':page,'page_size':page_size,'total':total}

@app.get('/api/v1/health')
def health():
    try:
        with engine.connect() as c: c.execute(text('SELECT 1'))
        return {'status':'ok','service':'wasteguard-api','database':'connected'}
    except Exception: return Response(content=json.dumps({'status':'degraded','database':'unavailable'}),status_code=503,media_type='application/json')


@app.post('/api/v1/auth/login')
def login(data: LoginIn, request: Request, response: Response, conn=Depends(db)):
    key = (request.client.host if request.client else 'unknown') + '|' + data.email.lower()
    now = time.time()
    LOGIN_FAILURES[key] = [x for x in LOGIN_FAILURES.get(key, []) if now - x < 900]

    if len(LOGIN_FAILURES[key]) >= 10:
        raise HTTPException(429, 'Too many login attempts. Try again in 15 minutes.')

    u = one(conn, "SELECT * FROM users WHERE lower(email)=lower(:email)", email=data.email)

    if not u or u['status'] != 'ACTIVE':
        LOGIN_FAILURES[key].append(now)
        raise HTTPException(401, 'Invalid credentials or disabled account')

    try:
        ph.verify(u['password_hash'], data.password)
    except VerifyMismatchError:
        LOGIN_FAILURES[key].append(now)
        q(conn, "UPDATE users SET failed_logins=failed_logins+1 WHERE id=:id", id=u['id'])
        conn.commit()
        raise HTTPException(401, 'Invalid credentials')

    roles = [
        x['code'] for x in rows(
            conn,
            "SELECT r.code FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=:id",
            id=u['id']
        )
    ]

    role = data.role or (roles[0] if len(roles) == 1 else None)

    if role not in roles:
        raise HTTPException(403, 'Select one of your assigned roles')

    LOGIN_FAILURES.pop(key, None)

    if role in ('ADMIN', 'GOV_OFFICER') and u['mfa_required']:
        if not u.get('mfa_secret_enc'):
            raise HTTPException(403, 'MFA enrollment is required. Contact the administrator to enroll an authenticator.')

        try:
            secret = mfa_cipher().decrypt(u['mfa_secret_enc'].encode()).decode()
        except (InvalidToken, AttributeError):
            raise HTTPException(503, 'MFA configuration is unavailable')

        if not verify_totp(secret, data.totp_code or ''):
            LOGIN_FAILURES.setdefault(key, []).append(now)
            raise HTTPException(401, 'Invalid authenticator code')

    refresh = secrets.token_urlsafe(48)
    csrf = csrf_value()
    fam = str(uuid.uuid4())
    exp = datetime.now(timezone.utc) + timedelta(days=REFRESH_DAYS)

    q(
        conn,
        "INSERT INTO refresh_tokens(user_id,family_id,token_hash,expires_at) VALUES(:u,:f,:h,:e)",
        u=u['id'],
        f=fam,
        h=hashlib.sha256(refresh.encode()).hexdigest(),
        e=exp
    )

    q(conn, "UPDATE users SET failed_logins=0 WHERE id=:id", id=u['id'])
    audit(conn, u['id'], role, 'LOGIN', 'USER', u['id'], ip=request.client.host if request.client else None)
    conn.commit()

    response.set_cookie(
        'wg_refresh',
        refresh,
        httponly=True,
        secure=os.getenv('COOKIE_SECURE', 'false').lower() == 'true',
        samesite='strict',
        path='/api/v1/auth',
        max_age=REFRESH_DAYS * 86400
    )

    response.set_cookie(
        'wg_csrf',
        csrf,
        httponly=False,
        secure=os.getenv('COOKIE_SECURE', 'false').lower() == 'true',
        samesite='strict',
        path='/',
        max_age=REFRESH_DAYS * 86400
    )

    return {
        'access_token': new_access(u['id'], role),
        'token_type': 'bearer',
        'expires_in': ACCESS_MINUTES * 60,
        'csrf_token': csrf,
        'user': public_user(conn, u['id']) | {'active_role': role}
    }

@app.post('/api/v1/auth/refresh')
def refresh(request: Request,response: Response,x_csrf_token: str|None=Header(default=None),conn=Depends(db)):
    cookie=request.cookies.get('wg_refresh'); csrf=request.cookies.get('wg_csrf')
    if not cookie or not csrf or not x_csrf_token or not hmac.compare_digest(csrf,x_csrf_token): raise HTTPException(403,'CSRF validation failed')
    digest=hashlib.sha256(cookie.encode()).hexdigest(); t=one(conn,"SELECT * FROM refresh_tokens WHERE token_hash=:h",h=digest)
    if not t: raise HTTPException(401,'Refresh session not found')
    if t['used_at'] or t['revoked_at']:
        q(conn,"UPDATE refresh_tokens SET revoked_at=now() WHERE family_id=:f",f=t['family_id']); conn.commit(); raise HTTPException(401,'Refresh token reuse detected; sign in again')
    if t['expires_at']<datetime.now(timezone.utc): raise HTTPException(401,'Refresh session expired')
    u=one(conn,"SELECT * FROM users WHERE id=:id AND status='ACTIVE'",id=t['user_id'])
    if not u: raise HTTPException(401,'Account unavailable')
    role=request.headers.get('X-Active-Role')
    if not role or not one(conn,"SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=:u AND r.code=:r",u=u['id'],r=role): raise HTTPException(403,'Valid active role required')
    nxt=secrets.token_urlsafe(48); ncsrf=csrf_value(); q(conn,"UPDATE refresh_tokens SET used_at=now() WHERE id=:id",id=t['id']); q(conn,"INSERT INTO refresh_tokens(user_id,family_id,token_hash,expires_at) VALUES(:u,:f,:h,:e)",u=u['id'],f=t['family_id'],h=hashlib.sha256(nxt.encode()).hexdigest(),e=datetime.now(timezone.utc)+timedelta(days=REFRESH_DAYS)); conn.commit()
    response.set_cookie('wg_refresh',nxt,httponly=True,secure=os.getenv('COOKIE_SECURE','false').lower()=='true',samesite='strict',path='/api/v1/auth',max_age=REFRESH_DAYS*86400); response.set_cookie('wg_csrf',ncsrf,httponly=False,secure=os.getenv('COOKIE_SECURE','false').lower()=='true',samesite='strict',path='/',max_age=REFRESH_DAYS*86400)
    return {'access_token':new_access(u['id'],role),'token_type':'bearer','expires_in':ACCESS_MINUTES*60,'csrf_token':ncsrf,'user':public_user(conn,u['id'])|{'active_role':role}}

@app.post('/api/v1/auth/logout')
def logout(request: Request,response: Response,x_csrf_token: str|None=Header(default=None),conn=Depends(db)):
    cookie=request.cookies.get('wg_refresh'); csrf=request.cookies.get('wg_csrf')
    if cookie and csrf and x_csrf_token and hmac.compare_digest(csrf,x_csrf_token): q(conn,"UPDATE refresh_tokens SET revoked_at=now() WHERE token_hash=:h",h=hashlib.sha256(cookie.encode()).hexdigest()); conn.commit()
    response.delete_cookie('wg_refresh',path='/api/v1/auth'); response.delete_cookie('wg_csrf',path='/'); return {'status':'logged_out'}

@app.get('/api/v1/auth/me')
def me(u=Depends(current_user),conn=Depends(db)): return public_user(conn,u['id'])|{'active_role':u['role']}

@app.post('/api/v1/auth/password-reset/request')
def reset_request(email: EmailStr,conn=Depends(db)):
    u=one(conn,"SELECT id FROM users WHERE lower(email)=lower(:e) AND status='ACTIVE'",e=email)
    if u:
        raw=secrets.token_urlsafe(32); q(conn,"INSERT INTO password_reset_tokens(user_id,token_hash,expires_at) VALUES(:u,:h,:e)",u=u['id'],h=hashlib.sha256(raw.encode()).hexdigest(),e=datetime.now(timezone.utc)+timedelta(minutes=30)); conn.commit()
        # Delivery is intentionally not exposed until an email provider is configured.
    return {'message':'If the account exists, password reset instructions will be sent.'}

@app.get('/api/v1/admin/overview')
def admin_overview(u=Depends(require('ADMIN')),conn=Depends(db)):
    return {'users':one(conn,'SELECT count(*) n FROM users')['n'],'active_users':one(conn,"SELECT count(*) n FROM users WHERE status='ACTIVE'")['n'],'locations':one(conn,'SELECT count(*) n FROM locations')['n'],'facilities':one(conn,'SELECT count(*) n FROM facilities')['n'],'waste_records':one(conn,'SELECT count(*) n FROM waste_lots')['n'],'pending_approvals':one(conn,"SELECT count(*) n FROM disposal_proposals WHERE status='SUBMITTED'")['n']}
@app.get('/api/v1/admin/users')
def admin_users(qs: str='',page:int=1,page_size:int=20,u=Depends(require('ADMIN')),conn=Depends(db)):
    page_size=min(max(page_size,1),100); params={'q':'%'+qs+'%'}
    items=rows(conn,"SELECT id,email,full_name,phone,status,preferred_language,created_at FROM users WHERE email ILIKE :q OR full_name ILIKE :q ORDER BY created_at DESC LIMIT :lim OFFSET :off",q=params['q'],lim=page_size,off=(page-1)*page_size)
    for x in items: x['id']=str(x['id']); x['roles']=[z['code'] for z in rows(conn,'SELECT r.code FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=:id',id=x['id'])]; x['location_ids']=[str(z['location_id']) for z in rows(conn,'SELECT location_id FROM user_locations WHERE user_id=:id',id=x['id'])]
    return {'items':items,'page':page,'page_size':page_size,'total':one(conn,"SELECT count(*) n FROM users WHERE email ILIKE :q OR full_name ILIKE :q",q=params['q'])['n']}
@app.post('/api/v1/admin/users',status_code=201)
def create_user(d:UserCreate,u=Depends(require('ADMIN')),conn=Depends(db)):
    if d.preferred_language not in ('en','ta','ml'): raise HTTPException(422,'Unsupported language')
    if not d.roles or set(d.roles)-{'ADMIN','SUPERVISOR','GOV_OFFICER','WORKER','FACILITY_OFFICER'}: raise HTTPException(422,'Invalid roles')
    try:
        uid=str(uuid.uuid4()); q(conn,"INSERT INTO users(id,email,full_name,phone,password_hash,department_id,preferred_language,mfa_required) VALUES(:id,:e,:n,:p,:h,:d,:l,:m)",id=uid,e=d.email,n=d.full_name,p=d.phone,h=ph.hash(d.password),d=d.department_id,l=d.preferred_language,m=bool(set(d.roles)&{'ADMIN','GOV_OFFICER'}))
        for role in d.roles: q(conn,"INSERT INTO user_roles(user_id,role_id) SELECT :u,id FROM roles WHERE code=:r",u=uid,r=role)
        if 'WORKER' in d.roles: q(conn,"INSERT INTO worker_profiles(user_id,employee_code) VALUES(:u,:c)",u=uid,c='WG-'+secrets.token_hex(4).upper())
        for loc in d.location_ids: q(conn,'INSERT INTO user_locations(user_id,location_id) VALUES(:u,:l)',u=uid,l=loc)
        audit(conn,u['id'],u['role'],'USER_CREATED','USER',uid,{'roles':d.roles}); conn.commit(); return public_user(conn,uid)
    except IntegrityError: conn.rollback(); raise HTTPException(409,'Email, role, department or location conflicts with existing data')
@app.patch('/api/v1/admin/users/{uid}')
def update_user(uid:str,d:UserUpdate,u=Depends(require('ADMIN')),conn=Depends(db)):
    target=one(conn,'SELECT id FROM users WHERE id=:id',id=uid)
    if not target: raise HTTPException(404,'User not found')
    if d.status and d.status not in ('ACTIVE','DISABLED','LOCKED'): raise HTTPException(422,'Invalid status')
    fields={k:v for k,v in d.model_dump(exclude_unset=True).items() if k in ('full_name','phone','status','preferred_language') and v is not None}
    if fields:
        sets=', '.join(f'{k}=:{k}' for k in fields); q(conn,f'UPDATE users SET {sets},updated_at=now() WHERE id=:id',**fields,id=uid)
    if d.status and d.status!='ACTIVE': q(conn,'UPDATE refresh_tokens SET revoked_at=now() WHERE user_id=:id AND revoked_at IS NULL',id=uid)
    if d.roles is not None:
        if set(d.roles)-{'ADMIN','SUPERVISOR','GOV_OFFICER','WORKER','FACILITY_OFFICER'}: raise HTTPException(422,'Invalid role')
        q(conn,'DELETE FROM user_roles WHERE user_id=:id',id=uid)
        for role in d.roles: q(conn,'INSERT INTO user_roles(user_id,role_id) SELECT :u,id FROM roles WHERE code=:r',u=uid,r=role)
    if d.location_ids is not None:
        q(conn,'DELETE FROM user_locations WHERE user_id=:id',id=uid)
        for loc in d.location_ids: q(conn,'INSERT INTO user_locations(user_id,location_id) VALUES(:u,:l)',u=uid,l=loc)
    audit(conn,u['id'],u['role'],'USER_UPDATED','USER',uid,fields); conn.commit(); return public_user(conn,uid)
@app.get('/api/v1/admin/roles')
def admin_roles(u=Depends(require('ADMIN')),conn=Depends(db)):
    return rows(conn,'SELECT code FROM roles ORDER BY code')
@app.get('/api/v1/admin/locations')
def admin_locations(u=Depends(current_user),conn=Depends(db)):
    if u['role']=='ADMIN': return rows(conn,'SELECT id,parent_id,type,name,active FROM locations ORDER BY type,name')
    return rows(conn,'SELECT l.id,l.parent_id,l.type,l.name,l.active FROM locations l JOIN user_locations ul ON ul.location_id=l.id WHERE ul.user_id=:u ORDER BY l.type,l.name',u=u['id'])
@app.post('/api/v1/admin/locations',status_code=201)
def create_location(d:LocationIn,u=Depends(require('ADMIN')),conn=Depends(db)):
    if d.type not in ('STATE','DISTRICT','INDUSTRIAL_AREA'): raise HTTPException(422,'Invalid location type')
    expected={'STATE':None,'DISTRICT':'STATE','INDUSTRIAL_AREA':'DISTRICT'}[d.type]
    if expected is None and d.parent_id: raise HTTPException(422,'A state cannot have a parent')
    if expected is not None and (not d.parent_id or not one(conn,'SELECT 1 FROM locations WHERE id=:id AND type=:t AND active=true',id=d.parent_id,t=expected)): raise HTTPException(422,f'{d.type} must be nested under an active {expected}')
    lid=str(uuid.uuid4());
    try: q(conn,'INSERT INTO locations(id,parent_id,type,name) VALUES(:id,:p,:t,:n)',id=lid,p=d.parent_id,t=d.type,n=d.name); audit(conn,u['id'],u['role'],'LOCATION_CREATED','LOCATION',lid); conn.commit(); return {'id':lid,'name':d.name,'type':d.type}
    except IntegrityError: conn.rollback(); raise HTTPException(409,'Location already exists or parent is invalid')

@app.get('/api/v1/dashboard')
def dashboard(u=Depends(current_user),conn=Depends(db)):
    role=u['role']; base="SELECT count(*) n FROM waste_lots w JOIN waste_locations wl ON wl.waste_id=w.id"; params={}
    if role!='ADMIN': base+=' JOIN user_locations ul ON ul.location_id=wl.location_id WHERE ul.user_id=:u'; params['u']=u['id']
    total=one(conn,base,**params)['n']; by=rows(conn,"SELECT w.status,count(*) total FROM waste_lots w JOIN waste_locations wl ON wl.waste_id=w.id"+(' JOIN user_locations ul ON ul.location_id=wl.location_id WHERE ul.user_id=:u' if role!='ADMIN' else '')+" GROUP BY w.status ORDER BY w.status",**params)
    return {'role':role,'total_waste_records':total,'by_status':by,'my_active_tasks':one(conn,"SELECT count(*) n FROM task_assignments WHERE worker_id=:u AND released_at IS NULL",u=u['id'])['n'] if role=='WORKER' else None}

@app.post('/api/v1/waste',status_code=201)
def create_waste(d:WasteIn,u=Depends(require('SUPERVISOR','ADMIN')),conn=Depends(db)):
    if u['role']!='ADMIN' and not one(conn,'SELECT 1 FROM user_locations WHERE user_id=:u AND location_id=:l',u=u['id'],l=d.location_id): raise HTTPException(404,'Location not found')
    wid=str(uuid.uuid4()); code='WG-'+datetime.now().strftime('%Y%m%d')+'-'+secrets.token_hex(3).upper()
    try:
        q(conn,"INSERT INTO waste_lots(id,waste_code,supervisor_id,description,capture_method,discovered_at,is_emergency) VALUES(:id,:code,:u,:desc,:cm,:dt,:em)",id=wid,code=code,u=u['id'],desc=d.description,cm=d.capture_method,dt=d.discovered_at,em=d.is_emergency)
        q(conn,"INSERT INTO waste_locations(waste_id,location_id,factory_name,site_address,latitude,longitude,gps_accuracy_m) VALUES(:w,:l,:f,:a,:lat,:lon,:gps)",w=wid,l=d.location_id,f=d.factory_name,a=d.site_address,lat=d.latitude,lon=d.longitude,gps=d.gps_accuracy_m)
        audit(conn,u['id'],u['role'],'WASTE_REGISTERED','WASTE',wid); conn.commit(); return {'id':wid,'waste_code':code,'status':'REGISTERED'}
    except IntegrityError: conn.rollback(); raise HTTPException(422,'Invalid location or waste details')
@app.get('/api/v1/waste')
def list_waste(status:str|None=None,location_id:str|None=None,page:int=1,page_size:int=20,u=Depends(current_user),conn=Depends(db)):
    page_size=min(max(page_size,1),100); where=[]; p={}
    if status: where.append('w.status=:s'); p['s']=status
    if location_id: where.append('wl.location_id=:l'); p['l']=location_id
    if u['role']!='ADMIN':
        if u['role']=='FACILITY_OFFICER': where.append('EXISTS(SELECT 1 FROM facility_requests fr JOIN facility_users fu ON fu.facility_id=fr.facility_id WHERE fr.waste_id=w.id AND fu.user_id=:u)')
        elif u['role']=='WORKER': where.append('EXISTS(SELECT 1 FROM tasks t JOIN task_assignments ta ON ta.task_id=t.id WHERE t.waste_id=w.id AND ta.worker_id=:u AND ta.released_at IS NULL)')
        else: where.append('EXISTS(SELECT 1 FROM user_locations ul WHERE ul.location_id=wl.location_id AND ul.user_id=:u)')
        p['u']=u['id']
    clause=(' WHERE '+' AND '.join(where)) if where else ''
    sql="SELECT w.id,w.waste_code,w.description,w.status,w.discovered_at,wl.location_id,wl.factory_name,wl.site_address FROM waste_lots w JOIN waste_locations wl ON wl.waste_id=w.id"+clause+" ORDER BY w.created_at DESC LIMIT :lim OFFSET :off"
    count="SELECT count(*) n FROM waste_lots w JOIN waste_locations wl ON wl.waste_id=w.id"+clause
    return {'items':rows(conn,sql,**p,lim=page_size,off=(page-1)*page_size),'page':page,'page_size':page_size,'total':one(conn,count,**p)['n']}
@app.get('/api/v1/waste/{wid}')
def get_waste(wid:str,u=Depends(current_user),conn=Depends(db)):
    w=scoped_waste(conn,u['id'],u['role'],wid); w['id']=str(w['id']); return w
@app.post('/api/v1/inspections',status_code=201)
def create_inspection(d:InspectionIn,u=Depends(require('SUPERVISOR','ADMIN')),conn=Depends(db)):
    scoped_waste(conn,u['id'],u['role'],d.waste_id); iid=str(uuid.uuid4()); q(conn,'INSERT INTO inspections(id,waste_id,inspected_by,inspected_at,notes) VALUES(:id,:w,:u,:at,:n)',id=iid,w=d.waste_id,u=u['id'],at=d.inspected_at,n=d.notes); conn.commit(); return {'id':iid}
@app.post('/api/v1/inspections/{iid}/samples',status_code=201)
def add_sample(iid:str,d:SampleIn,u=Depends(require('SUPERVISOR','ADMIN')),conn=Depends(db)):
    ins=one(conn,'SELECT waste_id FROM inspections WHERE id=:id',id=iid)
    if not ins: raise HTTPException(404,'Inspection not found')
    scoped_waste(conn,u['id'],u['role'],str(ins['waste_id'])); sid=str(uuid.uuid4())
    try: q(conn,'INSERT INTO samples(id,inspection_id,sample_ref) VALUES(:id,:i,:r)',id=sid,i=iid,r=d.sample_ref); conn.commit(); return {'id':sid,'sample_ref':d.sample_ref}
    except IntegrityError: conn.rollback(); raise HTTPException(409,'Sample reference already exists in this inspection')

@app.post('/api/v1/scans/upload-csv',status_code=202)
async def upload_csv(inspection_id:str=Form(...),instrument_type:str=Form(...),file:UploadFile=File(...),u=Depends(require('SUPERVISOR','ADMIN')),conn=Depends(db)):
    ins=one(conn,'SELECT waste_id FROM inspections WHERE id=:id',id=inspection_id)
    if not ins: raise HTTPException(404,'Inspection not found')
    scoped_waste(conn,u['id'],u['role'],str(ins['waste_id']))
    if instrument_type not in ('XRF','RAMAN'): raise HTTPException(422,'Instrument type must be XRF or RAMAN')
    if not file.filename or not file.filename.lower().endswith('.csv'): raise HTTPException(415,'Only CSV files are accepted')
    raw=await file.read(MAX_UPLOAD+1)
    if len(raw)>MAX_UPLOAD: raise HTTPException(413,'CSV exceeds 10 MB limit')
    if b'\x00' in raw: raise HTTPException(415,'Invalid CSV content')
    try: content=raw.decode('utf-8-sig'); reader=csv.DictReader(io.StringIO(content)); headers=reader.fieldnames or []
    except UnicodeDecodeError: raise HTTPException(422,'CSV must use UTF-8 encoding')
    required={'XRF':{'sample_ref','reading_id','instrument_type','measured_at','element','concentration','unit'},'RAMAN':{'sample_ref','reading_id','instrument_type','measured_at','compound_name','match_score'}}[instrument_type]
    if not required.issubset(set(headers)): raise HTTPException(422,'CSV headers missing: '+', '.join(sorted(required-set(headers))))
    sha=hashlib.sha256(raw).hexdigest(); fid=str(uuid.uuid4()); rid=str(uuid.uuid4()); jid=str(uuid.uuid4()); key=f'{instrument_type.lower()}/{uuid.uuid4().hex}.csv'; dest=DATA_DIR/'original-csv'/key; dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(raw)
    try:
        q(conn,'INSERT INTO files(id,object_key,original_name,content_type,size_bytes,sha256,uploaded_by) VALUES(:id,:key,:name,:ct,:sz,:sha,:u)',id=fid,key='original-csv/'+key,name=file.filename,ct='text/csv',sz=len(raw),sha=sha,u=u['id'])
        q(conn,'INSERT INTO uploaded_csv_reports(id,inspection_id,file_id,sha256,instrument_type) VALUES(:id,:i,:f,:s,:t)',id=rid,i=inspection_id,f=fid,s=sha,t=instrument_type)
        q(conn,"INSERT INTO jobs(id,type,payload) VALUES(:id,'PARSE_CSV',CAST(:p AS jsonb))",id=jid,p=json.dumps({'report_id':rid,'object_key':'original-csv/'+key,'instrument_type':instrument_type}))
        audit(conn,u['id'],u['role'],'CSV_UPLOADED','SCAN',rid,{'sha256':sha,'instrument':instrument_type}); conn.commit()
    except IntegrityError: conn.rollback(); dest.unlink(missing_ok=True); raise HTTPException(409,'This exact file was already uploaded for the inspection')
    return {'report_id':rid,'job_id':jid,'sha256':sha,'status':'QUEUED'}
@app.get('/api/v1/jobs/{jid}')
def job_status(jid:str,u=Depends(current_user),conn=Depends(db)):
    j=one(conn,'SELECT id,type,payload,status,error,attempts FROM jobs WHERE id=:id',id=jid)
    if not j: raise HTTPException(404,'Job not found')
    if u['role']!='ADMIN':
        if j['type']=='PARSE_CSV':
            r=one(conn,'SELECT i.waste_id FROM uploaded_csv_reports r JOIN inspections i ON i.id=r.inspection_id WHERE r.id=:id',id=j['payload'].get('report_id'))
            if not r: raise HTTPException(404,'Job not found')
            scoped_waste(conn,u['id'],u['role'],str(r['waste_id']))
        elif j['type']=='OCR_EVIDENCE':
            r=one(conn,'SELECT t.waste_id FROM uploaded_photos p JOIN tasks t ON t.id=p.task_id WHERE p.id=:id',id=j['payload'].get('photo_id'))
            if not r: raise HTTPException(404,'Job not found')
            scoped_waste(conn,u['id'],u['role'],str(r['waste_id']))
    return {k:j[k] for k in ('id','status','error','attempts')}
@app.get('/api/v1/scans/{rid}/results')
def scan_results(rid:str,u=Depends(current_user),conn=Depends(db)):
    r=one(conn,'SELECT r.*,i.waste_id FROM uploaded_csv_reports r JOIN inspections i ON i.id=r.inspection_id WHERE r.id=:id',id=rid)
    if not r: raise HTTPException(404,'Report not found')
    scoped_waste(conn,u['id'],u['role'],str(r['waste_id']))
    return {'id':rid,'status':r['status'],'errors':r['errors'],'readings':rows(conn,'SELECT sample_id,reading_id,measured_at,analyte,value,unit,error_2sigma,lod,match_score,quality_flag FROM processed_screening_data WHERE report_id=:r ORDER BY id',r=rid)}
@app.get('/api/v1/scans/{rid}/original')
def scan_original(rid:str,u=Depends(current_user),conn=Depends(db)):
    r=one(conn,'SELECT f.object_key,f.sha256,f.original_name,i.waste_id FROM uploaded_csv_reports r JOIN files f ON f.id=r.file_id JOIN inspections i ON i.id=r.inspection_id WHERE r.id=:id',id=rid)
    if not r: raise HTTPException(404,'Report not found')
    scoped_waste(conn,u['id'],u['role'],str(r['waste_id'])); return {'url':'/api/v1/files/'+r['object_key'],'sha256':r['sha256'],'original_name':r['original_name']}

@app.post('/api/v1/assessments',status_code=201)
def create_assessment(payload:dict[str,Any],u=Depends(require('SUPERVISOR','ADMIN')),conn=Depends(db)):
    wid=payload.get('waste_id'); scoped_waste(conn,u['id'],u['role'],wid); report_ids=payload.get('report_ids',[])
    if not report_ids: raise HTTPException(422,'At least one processed report is required')
    for rid in report_ids:
        r=one(conn,"SELECT status FROM uploaded_csv_reports r JOIN inspections i ON i.id=r.inspection_id WHERE r.id=:id AND i.waste_id=:w",id=rid,w=wid)
        if not r or r['status']!='PROCESSED': raise HTTPException(422,'All reports must belong to this waste record and be processed')
    dataset=one(conn,'SELECT version FROM reference_datasets ORDER BY created_at DESC LIMIT 1')
    if not dataset: raise HTTPException(503,'Reference dataset has not been loaded')
    # Demonstration-only screening: never a legal classification or disposal decision.
    readings=[]
    for rid in report_ids: readings += rows(conn,'SELECT analyte,value,unit,error_2sigma,lod,match_score,quality_flag FROM processed_screening_data WHERE report_id=:r ORDER BY id',r=rid)
    dataset_content=one(conn,'SELECT content FROM reference_datasets WHERE version=:v',v=dataset['version'])['content']; limits={x['element']:x['screen_mg_kg'] for x in dataset_content.get('elements',[])}; raman_min=float(dataset_content.get('raman_min_match',0.85))
    results=[]; missing=[]
    for reading in readings:
        analyte=reading['analyte']; value=reading['value']; result='INCONCLUSIVE'; action='Expert review and laboratory confirmation required'
        if reading['match_score'] is not None:
            if float(reading['match_score'])>=raman_min and reading['quality_flag']=='OK': result='COMPOUND_INDICATED'; action='Confirm compound identity before any treatment'
            else: result='INCONCLUSIVE'; action='Rescan or obtain laboratory confirmation'
        elif value is None:
            result='UNKNOWN'; action='Missing reading is not zero or safe; clarify detection status'; missing.append(analyte)
        elif analyte in limits:
            limit=float(limits[analyte]); err=float(reading['error_2sigma'] or 0)
            if abs(float(value)-limit)<=err: result='BORDERLINE'; action='Expert review and laboratory leach test required'
            elif float(value)>=limit: result='POSSIBLE_EXCEEDANCE'; action='Laboratory leach test required; screening value is not a legal limit'
            else: result='BELOW_SCREEN'; action='Not a clearance; further classification may still be required'
            if analyte=='Cr': action += '; chromium speciation (Cr(VI)) is needed'
        else: result='INCONCLUSIVE'; action='No demonstration screening value; expert review required'
        results.append({'analyte':analyte,'value':float(value) if value is not None else (float(reading['match_score']) if reading['match_score'] is not None else None),'unit':reading['unit'],'result':result,'action':action,'quality_flag':reading['quality_flag']})
    aid=str(uuid.uuid4()); vid=str(uuid.uuid4()); old=one(conn,'SELECT coalesce(max(version),0) v FROM assessment_versions av JOIN hazard_assessments ha ON ha.id=av.assessment_id WHERE ha.waste_id=:w',w=wid); version=old['v']+1
    ha=one(conn,'SELECT id FROM hazard_assessments WHERE waste_id=:w',w=wid)
    if not ha: aid=str(uuid.uuid4()); q(conn,'INSERT INTO hazard_assessments(id,waste_id) VALUES(:id,:w)',id=aid,w=wid)
    else: aid=str(ha['id'])
    result={'results':results,'missing':missing,'preliminary_category':'REQUIRES_EXPERT_REVIEW','uncertainty':'HIGH','expert_review_required':True,'disclaimer':'Demonstration screening only. Not a legal classification or treatment recommendation.'}
    q(conn,'INSERT INTO assessment_versions(id,assessment_id,version,dataset_version,rule_version,source_report_ids,processing_version,result,is_demonstration) VALUES(:id,:a,:v,:d,:r,:s,1,CAST(:j AS jsonb),true)',id=vid,a=aid,v=version,d=dataset['version'],r='demo-1',s=report_ids,j=json.dumps(result)); q(conn,"UPDATE waste_lots SET status='ASSESSED',updated_at=now() WHERE id=:w",w=wid); audit(conn,u['id'],u['role'],'ASSESSMENT_CREATED','ASSESSMENT',vid); conn.commit()
    return {'id':aid,'version_id':vid,'version':version,'is_demonstration':True,**result}
@app.post('/api/v1/proposals',status_code=201)
def create_proposal(d:ProposalIn,u=Depends(require('SUPERVISOR')),conn=Depends(db)):
    scoped_waste(conn,u['id'],u['role'],d.waste_id)
    if d.treatment_location not in ('ON_SITE','FACILITY','BOTH'): raise HTTPException(422,'Invalid treatment location')
    if not one(conn,'SELECT 1 FROM assessment_versions av JOIN hazard_assessments ha ON ha.id=av.assessment_id WHERE av.id=:id AND av.is_demonstration=true AND ha.waste_id=:w',id=d.assessment_version_id,w=d.waste_id): raise HTTPException(422,'Assessment version does not belong to this waste record')
    if not one(conn,'SELECT 1 FROM treatment_methods WHERE code=:c',c=d.method_code): raise HTTPException(422,'Unknown method code')
    ver=one(conn,'SELECT coalesce(max(version),0)+1 v FROM disposal_proposals WHERE waste_id=:w',w=d.waste_id)['v']; pid=str(uuid.uuid4()); q(conn,'INSERT INTO disposal_proposals(id,waste_id,version,assessment_version_id,method_code,treatment_location,justification,created_by) VALUES(:id,:w,:v,:a,:m,:t,:j,:u)',id=pid,w=d.waste_id,v=ver,a=d.assessment_version_id,m=d.method_code,t=d.treatment_location,j=d.justification,u=u['id']); conn.commit(); return {'id':pid,'status':'DRAFT','version':ver}
@app.patch('/api/v1/proposals/{pid}')
def submit_proposal(pid:str,payload:dict[str,Any],u=Depends(require('SUPERVISOR')),conn=Depends(db)):
    p=one(conn,'SELECT * FROM disposal_proposals WHERE id=:id',id=pid)
    if not p or str(p['created_by'])!=u['id']: raise HTTPException(404,'Proposal not found')
    if p['status'] not in ('DRAFT','CHANGES_REQUESTED'): raise HTTPException(409,'Only a draft or changes-requested proposal can be edited')
    updates={}
    for key in ('method_code','treatment_location','justification'):
        if key in payload: updates[key]=payload[key]
    method=updates.get('method_code',p['method_code']); location=updates.get('treatment_location',p['treatment_location']); justification=updates.get('justification',p['justification'])
    if location not in ('ON_SITE','FACILITY','BOTH') or not one(conn,'SELECT 1 FROM treatment_methods WHERE code=:c',c=method) or not str(justification).strip(): raise HTTPException(422,'Invalid method, treatment location or justification')
    if updates:
        q(conn,'UPDATE disposal_proposals SET method_code=:m,treatment_location=:t,justification=:j WHERE id=:id',m=method,t=location,j=justification,id=pid)
    if payload.get('submit') is True:
        q(conn,"UPDATE disposal_proposals SET status='SUBMITTED' WHERE id=:id",id=pid); q(conn,"UPDATE waste_lots SET status='PROPOSED',updated_at=now() WHERE id=:w",w=p['waste_id']); audit(conn,u['id'],u['role'],'PROPOSAL_SUBMITTED','PROPOSAL',pid)
    conn.commit(); return {'id':pid,'status':'SUBMITTED' if payload.get('submit') else p['status']}
@app.get('/api/v1/approvals/pending')
def pending_approvals(u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    return rows(conn,"SELECT p.id,p.waste_id,w.waste_code,p.method_code,p.treatment_location,p.justification,p.created_by,wl.location_id FROM disposal_proposals p JOIN waste_lots w ON w.id=p.waste_id JOIN waste_locations wl ON wl.waste_id=w.id JOIN user_locations ul ON ul.location_id=wl.location_id WHERE p.status='SUBMITTED' AND ul.user_id=:u ORDER BY p.version",u=u['id'])
@app.patch('/api/v1/approvals/{pid}')
def decide(pid:str,d:DecisionIn,u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    if d.decision not in ('APPROVED','REJECTED','CHANGES_REQUESTED') or not d.reason.strip(): raise HTTPException(422,'Valid decision and reason required')
    p=one(conn,'SELECT p.*,wl.location_id FROM disposal_proposals p JOIN waste_locations wl ON wl.waste_id=p.waste_id WHERE p.id=:id AND p.status=\'SUBMITTED\'',id=pid)
    if not p or not one(conn,'SELECT 1 FROM user_locations WHERE user_id=:u AND location_id=:l',u=u['id'],l=p['location_id']): raise HTTPException(404,'Proposal not found')
    if str(p['created_by'])==u['id']: raise HTTPException(403,'You cannot approve your own proposal')
    q(conn,'INSERT INTO approval_records(proposal_id,officer_id,decision,reason) VALUES(:p,:u,:d,:r)',p=pid,u=u['id'],d=d.decision,r=d.reason); q(conn,'UPDATE disposal_proposals SET status=:s WHERE id=:id',s=d.decision,pid=pid,id=pid); q(conn,'UPDATE waste_lots SET status=:s,updated_at=now() WHERE id=:w',s='APPROVED' if d.decision=='APPROVED' else ('CHANGES_REQUESTED' if d.decision=='CHANGES_REQUESTED' else 'PROPOSED'),w=p['waste_id']); audit(conn,u['id'],u['role'],'APPROVAL_DECIDED','PROPOSAL',pid,{'decision':d.decision}); conn.commit(); return {'status':d.decision}

@app.get('/api/v1/facilities')
def facilities(u=Depends(current_user),conn=Depends(db)):
    if u['role']=='ADMIN': return rows(conn,'SELECT id,name,authorisation_no,authorised_until,address,active FROM facilities ORDER BY name')
    if u['role']=='SUPERVISOR': return rows(conn,'SELECT DISTINCT f.id,f.name,f.authorisation_no,f.authorised_until,f.address,f.active FROM facilities f JOIN facility_service_areas fa ON fa.facility_id=f.id JOIN user_locations ul ON ul.location_id=fa.location_id WHERE ul.user_id=:u AND f.active=true AND f.authorised_until>=current_date',u=u['id'])
    return rows(conn,'SELECT f.id,f.name,f.authorisation_no,f.authorised_until,f.address,f.active FROM facilities f JOIN facility_users fu ON fu.facility_id=f.id WHERE fu.user_id=:u',u=u['id'])
@app.post('/api/v1/facility-requests',status_code=201)
def facility_request(payload:dict[str,Any],u=Depends(require('SUPERVISOR')),conn=Depends(db)):
    wid=payload.get('waste_id'); fid=payload.get('facility_id'); scoped_waste(conn,u['id'],u['role'],wid)
    f=one(conn,"SELECT * FROM facilities WHERE id=:id AND active=true AND authorised_until>=current_date",id=fid)
    if not f: raise HTTPException(422,'Facility is not currently authorised')
    proposal=one(conn,"SELECT * FROM disposal_proposals WHERE waste_id=:w AND status='APPROVED' ORDER BY version DESC LIMIT 1",w=wid)
    if not proposal: raise HTTPException(409,'Government approval is required before facility routing')
    if not one(conn,'SELECT 1 FROM facility_service_areas WHERE facility_id=:f AND location_id=:l',f=fid,l=scoped_waste(conn,u['id'],u['role'],wid)['location_id']): raise HTTPException(422,'Facility does not serve this location')
    if not one(conn,'SELECT 1 FROM facility_capabilities WHERE facility_id=:f AND method_code=:m',f=fid,m=proposal['method_code']): raise HTTPException(422,'Facility is not authorised for the approved method')
    rid=str(uuid.uuid4()); q(conn,"INSERT INTO facility_requests(id,waste_id,facility_id) VALUES(:id,:w,:f)",id=rid,w=wid,f=fid); conn.commit(); return {'id':rid,'status':'REQUESTED'}
@app.get('/api/v1/facility-requests')
def list_facility_requests(u=Depends(current_user),conn=Depends(db)):
    if u['role']=='ADMIN': return rows(conn,'SELECT fr.*,f.name facility_name,w.waste_code FROM facility_requests fr JOIN facilities f ON f.id=fr.facility_id JOIN waste_lots w ON w.id=fr.waste_id ORDER BY fr.id DESC')
    if u['role']=='FACILITY_OFFICER': return rows(conn,'SELECT fr.*,f.name facility_name,w.waste_code FROM facility_requests fr JOIN facilities f ON f.id=fr.facility_id JOIN waste_lots w ON w.id=fr.waste_id JOIN facility_users fu ON fu.facility_id=f.id WHERE fu.user_id=:u ORDER BY fr.id DESC',u=u['id'])
    if u['role']=='GOV_OFFICER': return rows(conn,'SELECT fr.*,f.name facility_name,w.waste_code FROM facility_requests fr JOIN facilities f ON f.id=fr.facility_id JOIN waste_lots w ON w.id=fr.waste_id JOIN waste_locations wl ON wl.waste_id=w.id JOIN user_locations ul ON ul.location_id=wl.location_id WHERE ul.user_id=:u ORDER BY fr.id DESC',u=u['id'])
    raise HTTPException(403,'Facility request access is restricted')
@app.patch('/api/v1/facility-requests/{rid}')
def decide_facility(rid:str,d:FacilityDecision,u=Depends(require('FACILITY_OFFICER')),conn=Depends(db)):
    r=one(conn,'SELECT fr.* FROM facility_requests fr JOIN facility_users fu ON fu.facility_id=fr.facility_id WHERE fr.id=:id AND fu.user_id=:u',id=rid,u=u['id'])
    if not r or r['status']!='REQUESTED': raise HTTPException(404,'Request not found')
    if d.status not in ('ACCEPTED','REJECTED'): raise HTTPException(422,'Invalid facility decision')
    q(conn,'UPDATE facility_requests SET status=:s,reason=:r,decided_by=:u,decided_at=now() WHERE id=:id',s=d.status,r=d.reason,u=u['id'],id=rid); q(conn,"UPDATE waste_lots SET status='FACILITY_ACCEPTED',updated_at=now() WHERE id=:w AND :s='ACCEPTED'",w=r['waste_id'],s=d.status); conn.commit(); return {'id':rid,'status':d.status}

@app.get('/api/v1/tasks/my')
def my_tasks(u=Depends(require('WORKER')),conn=Depends(db)):
    return rows(conn,"SELECT t.id,t.waste_id,w.waste_code,t.stage,t.status,t.queued_at,p.method_code,p.treatment_location FROM task_assignments a JOIN tasks t ON t.id=a.task_id JOIN waste_lots w ON w.id=t.waste_id JOIN disposal_proposals p ON p.id=t.proposal_id WHERE a.worker_id=:u AND a.released_at IS NULL ORDER BY a.assigned_at DESC",u=u['id'])
@app.patch('/api/v1/tasks/{tid}')
def update_task(tid:str,d:TaskUpdate,u=Depends(require('WORKER')),conn=Depends(db)):
    t=one(conn,'SELECT t.* FROM tasks t JOIN task_assignments a ON a.task_id=t.id WHERE t.id=:id AND a.worker_id=:u AND a.released_at IS NULL',id=tid,u=u['id'])
    if not t: raise HTTPException(404,'Assigned task not found')
    allowed={'ACTIVE':('RESERVED','PAUSED','SUBMITTED'),'PAUSED':('ACTIVE',),'SUBMITTED':('ACTIVE',),'DECLINED':('RESERVED',)}
    if d.status not in allowed.get(t['status'],()): raise HTTPException(409,'Invalid task state transition')
    q(conn,'UPDATE tasks SET status=:s WHERE id=:id',s=d.status,id=tid)
    if d.status=='ACTIVE': q(conn,'UPDATE task_assignments SET accepted_at=coalesce(accepted_at,now()) WHERE task_id=:t AND worker_id=:u AND released_at IS NULL',t=tid,u=u['id'])
    if d.note: q(conn,'INSERT INTO treatment_progress(task_id,worker_id,note) VALUES(:t,:u,:n)',t=tid,u=u['id'],n=d.note)
    if d.status=='DECLINED':
        q(conn,"UPDATE task_assignments SET released_at=now(),release_reason=:r WHERE task_id=:t AND worker_id=:u AND released_at IS NULL",r=d.note or 'Worker declined reservation',t=tid,u=u['id']); q(conn,"UPDATE tasks SET status='QUEUED' WHERE id=:t",t=tid); q(conn,"UPDATE worker_profiles SET availability='AVAILABLE',available_since=now() WHERE user_id=:u",u=u['id'])
    conn.commit(); return {'id':tid,'status':d.status}

@app.get('/api/v1/notifications')
def notifications(unread:bool=False,u=Depends(current_user),conn=Depends(db)):
    return rows(conn,'SELECT id,type,params,read_at,created_at FROM notifications WHERE user_id=:u'+(' AND read_at IS NULL' if unread else '')+' ORDER BY created_at DESC LIMIT 100',u=u['id'])
@app.patch('/api/v1/notifications/{nid}')
def read_notification(nid:int,u=Depends(current_user),conn=Depends(db)):
    r=q(conn,'UPDATE notifications SET read_at=now() WHERE id=:id AND user_id=:u',id=nid,u=u['id']); conn.commit();
    if r.rowcount==0: raise HTTPException(404,'Notification not found')
    return {'id':nid,'read':True}
@app.get('/api/v1/reports')
def reports(u=Depends(current_user),conn=Depends(db)):
    if u['role']=='ADMIN': return rows(conn,'SELECT * FROM report_waste_by_location ORDER BY location_id,status')
    return rows(conn,'SELECT r.* FROM report_waste_by_location r JOIN user_locations ul ON ul.location_id=r.location_id WHERE ul.user_id=:u ORDER BY r.status',u=u['id'])

@app.get('/api/v1/admin/health-detail')
def detail(u=Depends(require('ADMIN')),conn=Depends(db)):
    return {'db':'connected','storage':str(DATA_DIR),'mfa_provider':'not_configured','email_provider':'not_configured','demo_assessment':True}

# Admin facility and worker readiness controls
class FacilityIn(BaseModel): name:str; authorisation_no:str; authorised_until:date; address:str; method_codes:list[str]=[]; location_ids:list[str]=[]
class WorkerAvailability(BaseModel): availability:str
class AllocationIn(BaseModel): waste_id:str; stage:str='SITE'
@app.post('/api/v1/admin/facilities',status_code=201)
def create_facility(d:FacilityIn,u=Depends(require('ADMIN')),conn=Depends(db)):
    fid=str(uuid.uuid4())
    try:
        q(conn,'INSERT INTO facilities(id,name,authorisation_no,authorised_until,address) VALUES(:id,:n,:a,:until,:addr)',id=fid,n=d.name,a=d.authorisation_no,until=d.authorised_until,addr=d.address)
        for m in d.method_codes: q(conn,'INSERT INTO facility_capabilities(facility_id,method_code) VALUES(:f,:m)',f=fid,m=m)
        for l in d.location_ids: q(conn,'INSERT INTO facility_service_areas(facility_id,location_id) VALUES(:f,:l)',f=fid,l=l)
        audit(conn,u['id'],u['role'],'FACILITY_CREATED','FACILITY',fid); conn.commit(); return {'id':fid,'name':d.name}
    except IntegrityError: conn.rollback(); raise HTTPException(409,'Authorisation number, method or location conflicts with existing data')
@app.post('/api/v1/admin/facilities/{fid}/users/{uid}')
def link_facility_user(fid:str,uid:str,u=Depends(require('ADMIN')),conn=Depends(db)):
    try: q(conn,'INSERT INTO facility_users(facility_id,user_id) VALUES(:f,:u)',f=fid,u=uid); conn.commit(); return {'linked':True}
    except IntegrityError: conn.rollback(); raise HTTPException(409,'Facility or user not found, or already linked')
@app.patch('/api/v1/admin/workers/{uid}/availability')
def worker_availability(uid:str,d:WorkerAvailability,u=Depends(require('ADMIN','SUPERVISOR')),conn=Depends(db)):
    if d.availability not in ('AVAILABLE','UNAVAILABLE'): raise HTTPException(422,'Availability must be AVAILABLE or UNAVAILABLE')
    if u['role']=='SUPERVISOR' and not one(conn,'SELECT 1 FROM user_locations a JOIN user_locations b ON a.location_id=b.location_id WHERE a.user_id=:actor AND b.user_id=:worker',actor=u['id'],worker=uid): raise HTTPException(404,'Worker not found')
    result=q(conn,"UPDATE worker_profiles SET availability=:a,available_since=CASE WHEN :a='AVAILABLE' THEN now() ELSE NULL END WHERE user_id=:u",a=d.availability,u=uid)
    if result.rowcount==0: raise HTTPException(404,'Worker profile not found')
    conn.commit(); return {'user_id':uid,'availability':d.availability}

@app.post('/api/v1/tasks/allocate',status_code=201)
def allocate_task(d:AllocationIn,u=Depends(require('SUPERVISOR')),conn=Depends(db)):
    w=scoped_waste(conn,u['id'],u['role'],d.waste_id)
    if d.stage not in ('SITE','FACILITY'): raise HTTPException(422,'Invalid task stage')
    proposal=one(conn,"SELECT * FROM disposal_proposals WHERE waste_id=:w AND status='APPROVED' ORDER BY version DESC LIMIT 1",w=d.waste_id)
    if not proposal: raise HTTPException(409,'A government-approved proposal is required before task allocation')
    if d.stage=='FACILITY' and proposal['treatment_location']=='ON_SITE': raise HTTPException(409,'This proposal does not include a facility stage')
    if d.stage=='SITE' and proposal['treatment_location']=='FACILITY': raise HTTPException(409,'This proposal does not include an on-site stage')
    if d.stage=='FACILITY':
        if not one(conn,"SELECT 1 FROM facility_requests WHERE waste_id=:w AND status='ACCEPTED'",w=d.waste_id): raise HTTPException(409,'An accepted facility request is required before facility-stage allocation')
        transfer=one(conn,'SELECT received_at FROM waste_transfers WHERE waste_id=:w AND received_at IS NOT NULL ORDER BY received_at DESC LIMIT 1',w=d.waste_id)
        if not transfer: raise HTTPException(409,'Facility-stage allocation requires confirmed transfer receipt')
        if proposal['treatment_location']=='BOTH' and not one(conn,"SELECT 1 FROM tasks WHERE waste_id=:w AND stage='SITE' AND status='COMPLETED'",w=d.waste_id): raise HTTPException(409,'On-site stage must be verified before facility-stage allocation')
    try:
        # Lock order is task first, then worker. SKIP LOCKED allows concurrent allocators.
        existing=one(conn,"SELECT id,status FROM tasks WHERE waste_id=:w AND proposal_id=:p AND stage=:s",w=d.waste_id,p=proposal['id'],s=d.stage)
        if not existing:
            tid=str(uuid.uuid4()); q(conn,"INSERT INTO tasks(id,waste_id,proposal_id,stage,queued_at) VALUES(:id,:w,:p,:s,coalesce((SELECT decided_at FROM approval_records WHERE proposal_id=:p AND decision='APPROVED' ORDER BY decided_at LIMIT 1),now()))",id=tid,w=d.waste_id,p=proposal['id'],s=d.stage)
        task=one(conn,"SELECT t.id,t.status,t.waste_id,p.method_code,wl.location_id FROM tasks t JOIN disposal_proposals p ON p.id=t.proposal_id JOIN waste_locations wl ON wl.waste_id=t.waste_id JOIN user_locations ul ON ul.location_id=wl.location_id WHERE t.status='QUEUED' AND ul.user_id=:u ORDER BY t.queued_at,t.id FOR UPDATE OF t SKIP LOCKED LIMIT 1",u=u['id'])
        if not task: conn.commit(); return {'task_id':None,'status':'QUEUED','assigned':False,'reason':'No queued task is available in your authorised locations.'}
        worker=one(conn,"SELECT wp.user_id FROM worker_profiles wp JOIN worker_skills ws ON ws.user_id=wp.user_id JOIN user_locations ul ON ul.user_id=wp.user_id WHERE wp.availability='AVAILABLE' AND ws.method_code=:m AND ul.location_id=:l AND NOT EXISTS(SELECT 1 FROM task_assignments ta WHERE ta.worker_id=wp.user_id AND ta.released_at IS NULL) AND EXISTS(SELECT 1 FROM worker_certifications wc WHERE wc.user_id=wp.user_id AND wc.valid_from<=current_date AND wc.valid_until>=current_date) AND (:stage<>'FACILITY' OR EXISTS(SELECT 1 FROM facility_requests fr JOIN facility_users fu ON fu.facility_id=fr.facility_id WHERE fr.waste_id=:w AND fr.status='ACCEPTED' AND fu.user_id=wp.user_id)) ORDER BY wp.available_since NULLS LAST,wp.user_id FOR UPDATE OF wp SKIP LOCKED LIMIT 1",m=task['method_code'],l=task['location_id'],stage=d.stage,w=d.waste_id)
        if not worker: conn.commit(); return {'task_id':str(task['id']),'status':'QUEUED','assigned':False,'reason':'No eligible available worker with matching skill and valid certifications.'}
        aid=str(uuid.uuid4()); q(conn,'INSERT INTO task_assignments(id,task_id,worker_id,assigned_by,expires_at) VALUES(:id,:t,:w,:a,now()+interval \'4 hours\')',id=aid,t=task['id'],w=worker['user_id'],a=u['id']); q(conn,"UPDATE tasks SET status='RESERVED' WHERE id=:id",id=task['id']); q(conn,"UPDATE worker_profiles SET availability='BUSY' WHERE user_id=:u",u=worker['user_id']); q(conn,"INSERT INTO notifications(user_id,type,params) VALUES(:u,'TASK_ASSIGNED',CAST(:p AS jsonb))",u=worker['user_id'],p=json.dumps({'task_id':str(task['id']),'waste_code':w['waste_code']})); audit(conn,u['id'],u['role'],'TASK_ASSIGNED','TASK',task['id'],{'worker_id':str(worker['user_id'])}); conn.commit(); return {'task_id':str(task['id']),'assignment_id':aid,'worker_id':str(worker['user_id']),'status':'RESERVED','assigned':True}
    except HTTPException: conn.rollback(); raise
    except IntegrityError: conn.rollback(); raise HTTPException(409,'Concurrent allocation conflict; retry the allocation')

@app.post('/api/v1/complaints',status_code=201)
def create_complaint(payload:dict[str,Any],u=Depends(require('WORKER')),conn=Depends(db)):
    task_id=payload.get('task_id'); task=one(conn,'SELECT t.id,t.waste_id FROM tasks t JOIN task_assignments a ON a.task_id=t.id WHERE t.id=:t AND a.worker_id=:u AND a.released_at IS NULL',t=task_id,u=u['id']) if task_id else None
    if task_id and not task: raise HTTPException(404,'Assigned task not found')
    category=str(payload.get('category','SAFETY')); description=str(payload.get('description','')).strip(); priority=payload.get('priority','NORMAL')
    if not description or priority not in ('NORMAL','URGENT'): raise HTTPException(422,'Description and valid priority required')
    cid=str(uuid.uuid4()); q(conn,'INSERT INTO worker_complaints(id,worker_id,task_id,category,description,priority) VALUES(:id,:u,:t,:c,:d,:p)',id=cid,u=u['id'],t=task_id,c=category,d=description,p=priority)
    if priority=='URGENT' and task: q(conn,"UPDATE tasks SET status='PAUSED' WHERE id=:t AND status IN ('ACTIVE','RESERVED')",t=task_id)
    audit(conn,u['id'],u['role'],'COMPLAINT_SUBMITTED','COMPLAINT',cid,{'priority':priority}); conn.commit(); return {'id':cid,'status':'SUBMITTED'}

@app.get('/api/v1/complaints/my')
def my_complaints(u=Depends(require('WORKER')),conn=Depends(db)):
    return rows(conn,'SELECT id,task_id,category,description,priority,status,created_at FROM worker_complaints WHERE worker_id=:u ORDER BY created_at DESC',u=u['id'])
@app.patch('/api/v1/complaints/{cid}')
def update_complaint(cid:str,payload:dict[str,Any],u=Depends(require('SUPERVISOR','ADMIN')),conn=Depends(db)):
    c=one(conn,'SELECT * FROM worker_complaints WHERE id=:id',id=cid)
    if not c: raise HTTPException(404,'Complaint not found')
    if u['role']=='SUPERVISOR' and c['task_id']:
        if not one(conn,'SELECT 1 FROM tasks t JOIN waste_locations wl ON wl.waste_id=t.waste_id JOIN user_locations ul ON ul.location_id=wl.location_id WHERE t.id=:t AND ul.user_id=:u',t=c['task_id'],u=u['id']): raise HTTPException(404,'Complaint not found')
    status=payload.get('status','UNDER_REVIEW')
    if status not in ('UNDER_REVIEW','IN_PROGRESS','RESOLVED','CLOSED'): raise HTTPException(422,'Invalid complaint status')
    q(conn,'UPDATE worker_complaints SET status=:s,support_officer_id=:u,acknowledged_at=coalesce(acknowledged_at,now()) WHERE id=:id',s=status,u=u['id'],id=cid)
    if status in ('RESOLVED','CLOSED') and c['task_id']: q(conn,"UPDATE tasks SET status='ACTIVE' WHERE id=:t AND status='PAUSED'",t=c['task_id'])
    conn.commit(); return {'id':cid,'status':status}

@app.post('/api/v1/evidence/upload',status_code=201)
async def evidence_upload(task_id:str=Form(...),stage:str=Form(...),file:UploadFile=File(...),latitude:float|None=Form(default=None),longitude:float|None=Form(default=None),u=Depends(require('WORKER','FACILITY_OFFICER')),conn=Depends(db)):
    task=one(conn,'SELECT t.*,a.worker_id FROM tasks t LEFT JOIN task_assignments a ON a.task_id=t.id AND a.released_at IS NULL WHERE t.id=:t',t=task_id)
    if not task: raise HTTPException(404,'Task not found')
    if u['role']=='WORKER' and str(task['worker_id'])!=u['id']: raise HTTPException(404,'Task not found')
    if u['role']=='FACILITY_OFFICER' and not one(conn,"SELECT 1 FROM facility_requests fr JOIN facility_users fu ON fu.facility_id=fr.facility_id WHERE fr.waste_id=:w AND fu.user_id=:u AND fr.status='ACCEPTED'",w=task['waste_id'],u=u['id']): raise HTTPException(404,'Task not found')
    if stage not in ('BEFORE','DURING','AFTER','OFFICER'): raise HTTPException(422,'Invalid evidence stage')
    if not file.filename or not file.filename.lower().endswith(('.jpg','.jpeg','.png','.pdf')): raise HTTPException(415,'Only JPG, PNG or PDF evidence is accepted')
    raw=await file.read(MAX_UPLOAD+1)
    if len(raw)>MAX_UPLOAD: raise HTTPException(413,'Evidence exceeds 10 MB')
    import mimetypes
    content_type=mimetypes.guess_type(file.filename)[0] or 'application/octet-stream'; sha=hashlib.sha256(raw).hexdigest(); fid=str(uuid.uuid4()); eid=str(uuid.uuid4()); key=f'worker-evidence/{uuid.uuid4().hex}{Path(file.filename).suffix.lower()}'; dest=DATA_DIR/key; dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(raw)
    try:
        q(conn,'INSERT INTO files(id,object_key,original_name,content_type,size_bytes,sha256,uploaded_by) VALUES(:id,:k,:n,:c,:s,:h,:u)',id=fid,k=key,n=file.filename,c=content_type,s=len(raw),h=sha,u=u['id']); q(conn,'INSERT INTO uploaded_photos(id,task_id,file_id,stage,latitude,longitude) VALUES(:id,:t,:f,:s,:lat,:lon)',id=eid,t=task_id,f=fid,s=stage,lat=latitude,lon=longitude); conn.commit(); return {'id':eid,'sha256':sha,'status':'UPLOADED'}
    except Exception: conn.rollback(); dest.unlink(missing_ok=True); raise

@app.post('/api/v1/transfers',status_code=201)
def create_transfer(payload:dict[str,Any],u=Depends(require('SUPERVISOR')),conn=Depends(db)):
    wid=payload.get('waste_id'); scoped_waste(conn,u['id'],u['role'],wid); tid=str(uuid.uuid4())
    try:
        q(conn,'INSERT INTO waste_transfers(id,waste_id,manifest_no,transporter,vehicle_no,dispatched_at,dispatched_qty,unit) VALUES(:id,:w,:m,:t,:v,:d,:q,:unit)',id=tid,w=wid,m=payload['manifest_no'],t=payload['transporter'],v=payload['vehicle_no'],d=datetime.fromisoformat(str(payload['dispatched_at']).replace('Z','+00:00')),q=payload['dispatched_qty'],unit=payload['unit']); conn.commit(); return {'id':tid}
    except (IntegrityError,KeyError) as ex: conn.rollback(); raise HTTPException(422,'Invalid or duplicate transfer details')
@app.patch('/api/v1/transfers/{tid}/receive')
def receive_transfer(tid:str,payload:dict[str,Any],u=Depends(require('FACILITY_OFFICER')),conn=Depends(db)):
    t=one(conn,'SELECT wt.* FROM waste_transfers wt JOIN facility_requests fr ON fr.waste_id=wt.waste_id JOIN facility_users fu ON fu.facility_id=fr.facility_id WHERE wt.id=:id AND fu.user_id=:u',id=tid,u=u['id'])
    if not t: raise HTTPException(404,'Transfer not found')
    q(conn,'UPDATE waste_transfers SET received_at=:at,received_qty=:q,difference_reason=:r WHERE id=:id',at=datetime.fromisoformat(str(payload['received_at']).replace('Z','+00:00')),q=payload['received_qty'],r=payload.get('difference_reason'),id=tid); conn.commit(); return {'id':tid,'received':True}

@app.get('/api/v1/admin/methods')
def methods(u=Depends(current_user),conn=Depends(db)):
    return rows(conn,'SELECT code,name FROM treatment_methods ORDER BY code')

@app.get('/api/v1/safety-instructions/{method_code}')
def safety_instructions(method_code:str,language:str='en',u=Depends(current_user),conn=Depends(db)):
    x=one(conn,'SELECT method_code,language,ppe,steps,reviewed_by,reviewed_at FROM safety_instructions WHERE method_code=:m AND language=:l',m=method_code, l=language)
    if not x: raise HTTPException(404,'No reviewed instruction exists in this language. Unreviewed draft instructions must not be used as operating procedures.')
    if not x['reviewed_by'] or not x['reviewed_at']: return {'method_code':method_code,'language':'en','reviewed':False,'notice':'Unreviewed draft. Not an operating procedure. Do not use to perform treatment. Obtain an expert-approved site-specific procedure and SDS.'}
    return x

@app.post('/api/v1/admin/users/{uid}/mfa-enroll')
def enroll_user_mfa(uid:str,u=Depends(require('ADMIN')),conn=Depends(db)):
    target=one(conn,"SELECT id,email FROM users WHERE id=:id AND status='ACTIVE'",id=uid)
    if not target: raise HTTPException(404,'User not found')
    role=one(conn,"SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=:u AND r.code IN ('ADMIN','GOV_OFFICER')",u=uid)
    if not role: raise HTTPException(422,'MFA enrollment is only required for Admin and Government Officer accounts')
    secret=base64.b32encode(secrets.token_bytes(20)).decode().rstrip('='); encrypted=mfa_cipher().encrypt(secret.encode()).decode()
    q(conn,'UPDATE users SET mfa_required=true,mfa_secret_enc=:s,updated_at=now() WHERE id=:id',s=encrypted,id=uid); audit(conn,u['id'],u['role'],'MFA_ENROLLED','USER',uid); conn.commit()
    uri=f'otpauth://totp/WasteGuard%20AI:{target["email"]}?secret={secret}&issuer=WasteGuard%20AI&algorithm=SHA1&digits=6&period=30'
    return {'provisioning_uri':uri,'message':'Add this account to an authenticator app. This secret is shown once; do not share it.'}

class ResetComplete(BaseModel): token:str=Field(min_length=20,max_length=256); new_password:str=Field(min_length=12,max_length=256)
@app.post('/api/v1/auth/password-reset/complete')
def reset_complete(d:ResetComplete,conn=Depends(db)):
    token=one(conn,"SELECT * FROM password_reset_tokens WHERE token_hash=:h AND used_at IS NULL AND expires_at>now()",h=hashlib.sha256(d.token.encode()).hexdigest())
    if not token: raise HTTPException(400,'Reset token is invalid or expired')
    q(conn,'UPDATE users SET password_hash=:p,failed_logins=0,status=\'ACTIVE\',updated_at=now() WHERE id=:u',p=ph.hash(d.new_password),u=token['user_id']); q(conn,'UPDATE password_reset_tokens SET used_at=now() WHERE id=:id',id=token['id']); q(conn,'UPDATE refresh_tokens SET revoked_at=now() WHERE user_id=:u AND revoked_at IS NULL',u=token['user_id']); conn.commit(); return {'status':'password_updated'}

@app.get('/api/v1/files/{object_key:path}')
def download_private_file(object_key:str,u=Depends(current_user),conn=Depends(db)):
    f=one(conn,'SELECT f.*,r.id report_id,i.waste_id FROM files f LEFT JOIN uploaded_csv_reports r ON r.file_id=f.id LEFT JOIN inspections i ON i.id=r.inspection_id WHERE f.object_key=:k',k=object_key)
    if not f:
        f=one(conn,'SELECT f.*,p.id photo_id,t.waste_id FROM files f JOIN uploaded_photos p ON p.file_id=f.id JOIN tasks t ON t.id=p.task_id WHERE f.object_key=:k',k=object_key)
    if not f: raise HTTPException(404,'File not found')
    if not f:
        f=one(conn,'SELECT f.*,tc.waste_id FROM files f JOIN treatment_certificates tc ON tc.file_id=f.id WHERE f.object_key=:k',k=object_key)
    if not f: raise HTTPException(404,'File not found')
    if f.get('waste_id'): scoped_waste(conn,u['id'],u['role'],str(f['waste_id']))
    elif u['role']!='ADMIN': raise HTTPException(404,'File not found')
    path=(DATA_DIR/f['object_key']).resolve()
    if DATA_DIR.resolve() not in path.parents or not path.is_file(): raise HTTPException(404,'File not found')
    return FileResponse(path,media_type=f['content_type'],filename=f['original_name'])

@app.post('/api/v1/evidence/{eid}/ocr',status_code=202)
def queue_evidence_ocr(eid:str,u=Depends(require('GOV_OFFICER','SUPERVISOR')),conn=Depends(db)):
    p=one(conn,'SELECT p.*,t.waste_id FROM uploaded_photos p JOIN tasks t ON t.id=p.task_id WHERE p.id=:id',id=eid)
    if not p: raise HTTPException(404,'Evidence not found')
    scoped_waste(conn,u['id'],u['role'],str(p['waste_id'])); jid=str(uuid.uuid4()); q(conn,"INSERT INTO jobs(id,type,payload) VALUES(:id,'OCR_EVIDENCE',CAST(:p AS jsonb))",id=jid,p=json.dumps({'photo_id':eid})); conn.commit(); return {'job_id':jid,'status':'QUEUED'}
@app.patch('/api/v1/evidence/{eid}/verify')
def verify_evidence(eid:str,payload:dict[str,Any],u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    p=one(conn,'SELECT p.*,t.waste_id,wl.location_id FROM uploaded_photos p JOIN tasks t ON t.id=p.task_id JOIN waste_locations wl ON wl.waste_id=t.waste_id WHERE p.id=:id',id=eid)
    if not p or not one(conn,'SELECT 1 FROM user_locations WHERE user_id=:u AND location_id=:l',u=u['id'],l=p['location_id']): raise HTTPException(404,'Evidence not found')
    outcome=payload.get('outcome'); note=str(payload.get('note','')).strip()
    if outcome not in ('ACCEPTED','REJECTED') or not note: raise HTTPException(422,'Outcome and review note required')
    flags=payload.get('flags',[]); q(conn,'INSERT INTO evidence_verifications(photo_id,flags,reviewed_by,outcome,note) VALUES(:p,:f,:u,:o,:n)',p=eid,f=flags,u=u['id'],o=outcome,n=note); audit(conn,u['id'],u['role'],'EVIDENCE_VERIFIED','EVIDENCE',eid,{'outcome':outcome,'flags':flags}); conn.commit(); return {'id':eid,'outcome':outcome}

@app.post('/api/v1/disposal/{rid}/inspection',status_code=201)
def facility_inspection(rid:str,payload:dict[str,Any],u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    task=one(conn,"SELECT t.*,wl.location_id FROM tasks t JOIN waste_locations wl ON wl.waste_id=t.waste_id JOIN facility_requests fr ON fr.waste_id=t.waste_id WHERE fr.id=:r AND t.stage='FACILITY'",r=rid)
    if not task or not one(conn,'SELECT 1 FROM user_locations WHERE user_id=:u AND location_id=:l',u=u['id'],l=task['location_id']): raise HTTPException(404,'Facility request not found')
    iid=str(uuid.uuid4()); q(conn,'INSERT INTO facility_inspections(id,task_id,officer_id,visited_at,latitude,longitude,findings) VALUES(:id,:t,:u,:v,:lat,:lon,:f)',id=iid,t=task['id'],u=u['id'],v=datetime.fromisoformat(str(payload['visited_at']).replace('Z','+00:00')),lat=payload.get('latitude'),lon=payload.get('longitude'),f=payload['findings']); q(conn,'INSERT INTO verification_checklists(inspection_id,items) VALUES(:i,CAST(:j AS jsonb))',i=iid,j=json.dumps(payload.get('checklist',[]))); conn.commit(); return {'id':iid}
@app.post('/api/v1/disposal/{rid}/verification',status_code=201)
def verify_treatment(rid:str,payload:dict[str,Any],u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    task=one(conn,'SELECT t.*,wl.location_id FROM tasks t JOIN waste_locations wl ON wl.waste_id=t.waste_id JOIN facility_requests fr ON fr.waste_id=t.waste_id WHERE fr.id=:r',r=rid)
    if not task or not one(conn,'SELECT 1 FROM user_locations WHERE user_id=:u AND location_id=:l',u=u['id'],l=task['location_id']): raise HTTPException(404,'Disposal request not found')
    decision=payload.get('decision'); remarks=str(payload.get('remarks','')).strip()
    if decision not in ('VERIFIED','REWORK_REQUIRED','EVIDENCE_REJECTED','MANUAL_REVIEW') or not remarks: raise HTTPException(422,'Decision and remarks required')
    if decision=='VERIFIED':
        evidence=one(conn,"SELECT count(*) total,count(*) FILTER (WHERE EXISTS(SELECT 1 FROM evidence_verifications ev WHERE ev.photo_id=up.id AND ev.outcome='ACCEPTED')) accepted FROM uploaded_photos up WHERE up.task_id=:t",t=task['id'])
        if evidence['total']==0 or evidence['accepted']!=evidence['total']: raise HTTPException(409,'All submitted evidence must be reviewed and accepted before treatment verification')
    q(conn,'INSERT INTO treatment_verifications(task_id,officer_id,decision,remarks) VALUES(:t,:u,:d,:r)',t=task['id'],u=u['id'],d=decision,r=remarks)
    state={'VERIFIED':'COMPLETED','REWORK_REQUIRED':'REWORK','EVIDENCE_REJECTED':'REWORK','MANUAL_REVIEW':'SUBMITTED'}[decision]; q(conn,'UPDATE tasks SET status=:s WHERE id=:t',s=state,t=task['id'])
    if decision=='VERIFIED':
        q(conn,"UPDATE task_assignments SET released_at=now(),release_reason='TASK_VERIFIED' WHERE task_id=:t AND released_at IS NULL",t=task['id']); q(conn,"UPDATE worker_profiles SET availability='AVAILABLE',available_since=now() WHERE user_id IN (SELECT worker_id FROM task_assignments WHERE task_id=:t)",t=task['id'])
    audit(conn,u['id'],u['role'],'TREATMENT_VERIFIED','TASK',task['id'],{'decision':decision}); conn.commit(); return {'status':state}
@app.post('/api/v1/disposal/{rid}/certificate',status_code=201)
def issue_certificate(rid:str,u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    request=one(conn,"SELECT fr.*,w.waste_code,w.id waste_id,wl.location_id FROM facility_requests fr JOIN waste_lots w ON w.id=fr.waste_id JOIN waste_locations wl ON wl.waste_id=w.id WHERE fr.id=:r AND fr.status='ACCEPTED'",r=rid)
    if not request or not one(conn,'SELECT 1 FROM user_locations WHERE user_id=:u AND location_id=:l',u=u['id'],l=request['location_id']): raise HTTPException(404,'Disposal request not found')
    stages=rows(conn,"SELECT t.id,t.stage,t.status FROM tasks t WHERE t.waste_id=:w AND t.proposal_id IN (SELECT id FROM disposal_proposals WHERE waste_id=:w AND status='APPROVED')",w=request['waste_id'])
    if not stages or any(x['status']!='COMPLETED' for x in stages): raise HTTPException(409,'Certificate blocked: every required treatment stage must be verified and completed')
    previous=one(conn,'SELECT coalesce(max(revision),0) rev FROM treatment_certificates WHERE waste_id=:w',w=request['waste_id']); revision=previous['rev']+1; cert='WG-CERT-'+request['waste_code']+'-'+str(revision); snap={'waste_code':request['waste_code'],'facility_request_id':rid,'verified_tasks':[{'id':str(x['id']),'stage':x['stage']} for x in stages],'issued_at':datetime.now(timezone.utc).isoformat(),'issued_by':u['id']}
    # Store a private, human-readable certificate snapshot. PDF rendering can be added by the deployment image.
    raw=('WASTEGUARD AI TREATMENT CERTIFICATE\n'+json.dumps(snap,indent=2)).encode(); sha=hashlib.sha256(raw).hexdigest(); fid=str(uuid.uuid4()); key=f'completion-certificates/{uuid.uuid4().hex}.txt'; dest=DATA_DIR/key; dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(raw)
    q(conn,'INSERT INTO files(id,object_key,original_name,content_type,size_bytes,sha256,uploaded_by) VALUES(:id,:k,:n,:c,:s,:h,:u)',id=fid,k=key,n=cert+'.txt',c='text/plain',s=len(raw),h=sha,u=u['id']); q(conn,'INSERT INTO treatment_certificates(id,waste_id,certificate_no,revision,snapshot,file_id,issued_by) VALUES(:id,:w,:c,:r,CAST(:s AS jsonb),:f,:u)',id=str(uuid.uuid4()),w=request['waste_id'],c=cert,r=revision,s=json.dumps(snap),f=fid,u=u['id']); q(conn,"UPDATE waste_lots SET status='CLOSED',updated_at=now() WHERE id=:w",w=request['waste_id']); audit(conn,u['id'],u['role'],'CERTIFICATE_ISSUED','CERTIFICATE',cert); conn.commit(); return {'certificate_no':cert,'revision':revision,'download_url':'/api/v1/files/'+key}

class QualificationIn(BaseModel): method_code:str; certificate_name:str; certificate_no:str; valid_from:datetime; valid_until:datetime
@app.post('/api/v1/admin/workers/{uid}/qualifications',status_code=201)
def add_worker_qualification(uid:str,d:QualificationIn,u=Depends(require('ADMIN')),conn=Depends(db)):
    if not one(conn,'SELECT 1 FROM worker_profiles WHERE user_id=:u',u=uid): raise HTTPException(404,'Worker profile not found')
    if d.valid_until.date()<d.valid_from.date(): raise HTTPException(422,'Certification expiry must not precede its start date')
    if not one(conn,'SELECT 1 FROM treatment_methods WHERE code=:m',m=d.method_code): raise HTTPException(422,'Unknown treatment method')
    q(conn,'INSERT INTO worker_skills(user_id,method_code) VALUES(:u,:m) ON CONFLICT DO NOTHING',u=uid,m=d.method_code)
    cid=str(uuid.uuid4()); q(conn,'INSERT INTO worker_certifications(id,user_id,name,certificate_no,valid_from,valid_until) VALUES(:id,:u,:n,:c,:f,:t)',id=cid,u=uid,n=d.certificate_name,c=d.certificate_no,f=d.valid_from.date(),t=d.valid_until.date()); conn.commit(); return {'id':cid,'worker_id':uid,'method_code':d.method_code}
@app.get('/api/v1/complaints')
def complaints(u=Depends(require('SUPERVISOR','ADMIN')),conn=Depends(db)):
    if u['role']=='ADMIN': return rows(conn,'SELECT c.*,w.waste_code FROM worker_complaints c LEFT JOIN tasks t ON t.id=c.task_id LEFT JOIN waste_lots w ON w.id=t.waste_id ORDER BY c.created_at DESC')
    return rows(conn,'SELECT c.*,w.waste_code FROM worker_complaints c LEFT JOIN tasks t ON t.id=c.task_id LEFT JOIN waste_lots w ON w.id=t.waste_id JOIN waste_locations wl ON wl.waste_id=t.waste_id JOIN user_locations ul ON ul.location_id=wl.location_id WHERE ul.user_id=:u ORDER BY c.created_at DESC',u=u['id'])

@app.get('/api/v1/evidence/pending')
def pending_evidence(u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    return rows(conn,"SELECT p.id,p.task_id,p.stage,p.latitude,p.longitude,f.original_name,f.object_key,f.uploaded_at,w.waste_code FROM uploaded_photos p JOIN tasks t ON t.id=p.task_id JOIN waste_lots w ON w.id=t.waste_id JOIN waste_locations wl ON wl.waste_id=w.id JOIN user_locations ul ON ul.location_id=wl.location_id JOIN files f ON f.id=p.file_id LEFT JOIN evidence_verifications v ON v.photo_id=p.id WHERE ul.user_id=:u AND v.id IS NULL ORDER BY f.uploaded_at",u=u['id'])
@app.get('/api/v1/tasks/facility')
def facility_tasks(u=Depends(require('FACILITY_OFFICER')),conn=Depends(db)):
    return rows(conn,"SELECT t.id,t.waste_id,w.waste_code,t.stage,t.status,t.queued_at,p.method_code,fr.id facility_request_id FROM tasks t JOIN waste_lots w ON w.id=t.waste_id JOIN disposal_proposals p ON p.id=t.proposal_id JOIN facility_requests fr ON fr.waste_id=w.id JOIN facility_users fu ON fu.facility_id=fr.facility_id WHERE fu.user_id=:u AND fr.status='ACCEPTED' AND t.stage='FACILITY' ORDER BY t.queued_at",u=u['id'])
@app.patch('/api/v1/facility/tasks/{tid}')
def facility_task_update(tid:str,d:TaskUpdate,u=Depends(require('FACILITY_OFFICER')),conn=Depends(db)):
    t=one(conn,"SELECT t.* FROM tasks t JOIN facility_requests fr ON fr.waste_id=t.waste_id JOIN facility_users fu ON fu.facility_id=fr.facility_id WHERE t.id=:t AND fu.user_id=:u AND fr.status='ACCEPTED' AND t.stage='FACILITY'",t=tid,u=u['id'])
    if not t: raise HTTPException(404,'Facility task not found')
    if d.status not in ('ACTIVE','SUBMITTED') or (d.status=='ACTIVE' and t['status'] not in ('RESERVED','QUEUED')) or (d.status=='SUBMITTED' and t['status']!='ACTIVE'): raise HTTPException(409,'Invalid facility task transition')
    q(conn,'UPDATE tasks SET status=:s WHERE id=:t',s=d.status,t=tid); conn.commit(); return {'id':tid,'status':d.status}

@app.get('/api/v1/auth/csrf')
def get_csrf(request:Request,response:Response):
    token=request.cookies.get('wg_csrf') or csrf_value()
    response.set_cookie('wg_csrf',token,httponly=False,secure=os.getenv('COOKIE_SECURE','false').lower()=='true',samesite='strict',path='/',max_age=REFRESH_DAYS*86400)
    return {'csrf_token':token}

@app.get('/api/v1/inspections')
def list_inspections(waste_id:str|None=None,u=Depends(current_user),conn=Depends(db)):
    sql='SELECT i.id,i.waste_id,i.inspected_by,i.inspected_at,i.notes,w.waste_code FROM inspections i JOIN waste_lots w ON w.id=i.waste_id JOIN waste_locations wl ON wl.waste_id=w.id'
    params={}
    if u['role']!='ADMIN': sql+=' JOIN user_locations ul ON ul.location_id=wl.location_id WHERE ul.user_id=:u'; params['u']=u['id']
    if waste_id:
        sql+=(' AND' if ' WHERE ' in sql else ' WHERE ')+' i.waste_id=:w'; params['w']=waste_id
    return rows(conn,sql+' ORDER BY i.inspected_at DESC',**params)

class DepartmentIn(BaseModel): name:str=Field(min_length=2,max_length=120)
@app.get('/api/v1/admin/departments')
def departments(u=Depends(require('ADMIN')),conn=Depends(db)):
    return rows(conn,'SELECT id,name,created_at FROM departments ORDER BY name')
@app.post('/api/v1/admin/departments',status_code=201)
def create_department(d:DepartmentIn,u=Depends(require('ADMIN')),conn=Depends(db)):
    try:
        did=str(uuid.uuid4()); q(conn,'INSERT INTO departments(id,name) VALUES(:id,:n)',id=did,n=d.name); audit(conn,u['id'],u['role'],'DEPARTMENT_CREATED','DEPARTMENT',did); conn.commit(); return {'id':did,'name':d.name}
    except IntegrityError: conn.rollback(); raise HTTPException(409,'Department name already exists')

@app.get('/api/v1/assessments/{aid}')
def get_assessment(aid:str,u=Depends(current_user),conn=Depends(db)):
    a=one(conn,'SELECT ha.id,ha.waste_id FROM hazard_assessments ha WHERE ha.id=:id',id=aid)
    if not a: raise HTTPException(404,'Assessment not found')
    scoped_waste(conn,u['id'],u['role'],str(a['waste_id']))
    versions=rows(conn,'SELECT id,version,dataset_version,rule_version,source_report_ids,processing_version,result,is_demonstration,created_at FROM assessment_versions WHERE assessment_id=:a ORDER BY version DESC',a=aid)
    return {'id':aid,'waste_id':str(a['waste_id']),'versions':versions}

@app.get('/api/v1/tasks/pending-verification')
def tasks_pending_verification(u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    return rows(conn,"SELECT t.id,t.waste_id,w.waste_code,t.stage,t.status,p.method_code,wl.location_id FROM tasks t JOIN waste_lots w ON w.id=t.waste_id JOIN disposal_proposals p ON p.id=t.proposal_id JOIN waste_locations wl ON wl.waste_id=w.id JOIN user_locations ul ON ul.location_id=wl.location_id WHERE ul.user_id=:u AND t.status='SUBMITTED' ORDER BY t.queued_at",u=u['id'])
@app.post('/api/v1/tasks/{tid}/verification',status_code=201)
def verify_task_stage(tid:str,payload:dict[str,Any],u=Depends(require('GOV_OFFICER')),conn=Depends(db)):
    task=one(conn,"SELECT t.*,wl.location_id FROM tasks t JOIN waste_locations wl ON wl.waste_id=t.waste_id WHERE t.id=:t AND t.status='SUBMITTED'",t=tid)
    if not task or not one(conn,'SELECT 1 FROM user_locations WHERE user_id=:u AND location_id=:l',u=u['id'],l=task['location_id']): raise HTTPException(404,'Task not found')
    decision=payload.get('decision'); remarks=str(payload.get('remarks','')).strip()
    if decision not in ('VERIFIED','REWORK_REQUIRED','EVIDENCE_REJECTED','MANUAL_REVIEW') or not remarks: raise HTTPException(422,'Decision and remarks required')
    if decision=='VERIFIED':
        evidence=one(conn,"SELECT count(*) total,count(*) FILTER (WHERE EXISTS(SELECT 1 FROM evidence_verifications ev WHERE ev.photo_id=up.id AND ev.outcome='ACCEPTED')) accepted FROM uploaded_photos up WHERE up.task_id=:t",t=tid)
        if evidence['total']==0 or evidence['accepted']!=evidence['total']: raise HTTPException(409,'All submitted evidence must be reviewed and accepted before treatment verification')
    q(conn,'INSERT INTO treatment_verifications(task_id,officer_id,decision,remarks) VALUES(:t,:u,:d,:r)',t=tid,u=u['id'],d=decision,r=remarks)
    state={'VERIFIED':'COMPLETED','REWORK_REQUIRED':'REWORK','EVIDENCE_REJECTED':'REWORK','MANUAL_REVIEW':'SUBMITTED'}[decision]; q(conn,'UPDATE tasks SET status=:s WHERE id=:t',s=state,t=tid)
    if decision=='VERIFIED':
        q(conn,"UPDATE task_assignments SET released_at=now(),release_reason='TASK_VERIFIED' WHERE task_id=:t AND released_at IS NULL",t=tid); q(conn,"UPDATE worker_profiles SET availability='AVAILABLE',available_since=now() WHERE user_id IN (SELECT worker_id FROM task_assignments WHERE task_id=:t)",t=tid)
    audit(conn,u['id'],u['role'],'TREATMENT_VERIFIED','TASK',tid,{'decision':decision}); conn.commit(); return {'id':tid,'status':state}
