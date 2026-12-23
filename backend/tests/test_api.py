import os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault('DATABASE_URL','sqlite+pysqlite:///:memory:')
os.environ.setdefault('TOKEN_SIGNING_KEY','unit-test-signing-key-that-is-not-for-production')
from fastapi.testclient import TestClient
from app.main import app, encode_token, decode_token, totp, verify_totp

client=TestClient(app)

def test_health_and_openapi():
    response=client.get('/api/v1/health')
    assert response.status_code==200
    assert response.json()['status']=='ok'
    assert client.get('/api/v1/openapi.json').status_code==200

def test_protected_endpoint_rejects_anonymous_user():
    response=client.get('/api/v1/admin/users')
    assert response.status_code==401

def test_signed_access_token_and_tamper_detection():
    token=encode_token({'sub':'test-user','role':'ADMIN','exp':4102444800})
    assert decode_token(token)['role']=='ADMIN'
    try:
        decode_token(token+'x')
        assert False, 'Tampered token must be rejected'
    except Exception as exc:
        assert getattr(exc,'status_code',None)==401

def test_totp_validation():
    secret='JBSWY3DPEHPK3PXP'
    code=totp(secret)
    assert verify_totp(secret,code)
    assert not verify_totp(secret,'999999')

def test_api_error_envelope_has_correlation_id():
    response=client.get('/api/v1/admin/users')
    body=response.json()
    assert response.status_code==401
    assert body['error']['code']=='UNAUTHENTICATED'
    assert body['error']['correlation_id']
