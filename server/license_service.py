"""LicenseKit managed activation: WSGI service, SQLite transactions, Ed25519 LK1.
Run behind TLS and a rate-limiting reverse proxy. No credentials in URL/logs.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAX_BODY=65536
MAX_TIME=253402300799
ID=re.compile(r'[A-Za-z0-9_.:-]{1,128}\Z')
KID=re.compile(r'[A-Za-z0-9_:-]{1,128}\Z')
SECRET=re.compile(r'[A-Za-z0-9_-]{43}\Z')

def b64(b): return base64.urlsafe_b64encode(b).decode('ascii').rstrip('=')
def digest(s): return hashlib.sha256(s.encode('ascii')).hexdigest()
def secret(): return secrets.token_urlsafe(32)
def canonical(x): return json.dumps(x,separators=(',',':'),ensure_ascii=True,allow_nan=False)
def no_duplicates(pairs):
    result={}
    for k,v in pairs:
        if k in result: raise ValueError('duplicate key')
        result[k]=v
    return result

class ApiError(Exception):
    def __init__(self,status,code): self.status,self.code=status,code

def require(condition,code='invalid_request',status=400):
    if not condition: raise ApiError(status,code)
def scoped(value): return isinstance(value,str) and ID.fullmatch(value) is not None
def credential(value): return isinstance(value,str) and SECRET.fullmatch(value) is not None
def shape(body,required,optional=()):
    require(isinstance(body,dict) and set(required)<=body.keys()<=set(required)|set(optional))
def same(a,b): return hmac.compare_digest(a,b)
def integer(x,lo,hi): return type(x) is int and lo<=x<=hi

def sign(sk,kid,claims):
    payload=b64(canonical(claims).encode('utf-8'))
    signature=sk.sign(b'LicenseKit/v1\0'+kid.encode('ascii')+b'.'+payload.encode('ascii'))
    return f'LK1.{kid}.{payload}.{b64(signature)}'

SCHEMA='''
CREATE TABLE IF NOT EXISTS licenses(
 id TEXT PRIMARY KEY, product TEXT NOT NULL, tier TEXT NOT NULL, features TEXT NOT NULL,
 code_hash TEXT NOT NULL UNIQUE, seat_limit INTEGER NOT NULL CHECK(seat_limit>0),
 expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
 created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices(
 license_id TEXT NOT NULL REFERENCES licenses(id), device_id TEXT NOT NULL,
 secret_hash TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','released','revoked')),
 created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
 PRIMARY KEY(license_id,device_id));
CREATE TABLE IF NOT EXISTS audit(
 seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL, license_id TEXT NOT NULL,
 device_id TEXT);
CREATE INDEX IF NOT EXISTS devices_active ON devices(license_id,status);
'''

class Service:
    def __init__(self,db,signing_key,kid,admin_token,ttl=3600,clock=time.time):
        if not credential(admin_token) or not isinstance(kid,str) or not KID.fullmatch(kid) or not integer(ttl,60,86400):
            raise ValueError('invalid server configuration')
        self.db=str(db); self.sk=signing_key; self.kid=kid; self.admin_hash=digest(admin_token); self.ttl=ttl; self.clock=clock
        # Require a private directory in production. Exclusive creation avoids world-readable DB.
        p=Path(self.db)
        if not p.is_absolute(): raise ValueError('database path must be absolute')
        if p.is_symlink(): raise ValueError('database must not be a symlink')
        try:
            fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.close(fd)
        except FileExistsError: pass
        if os.name=='posix' and (p.stat().st_mode&0o077 or p.parent.stat().st_mode&0o077):
            raise ValueError('database and parent must be private (0600/0700)')
        with self.tx() as con: con.executescript(SCHEMA)
    def now(self):
        t=int(self.clock()); require(0<=t<MAX_TIME-86400,'clock_invalid',503); return t
    @contextmanager
    def tx(self):
        con=sqlite3.connect(self.db,timeout=10,isolation_level=None)
        con.row_factory=sqlite3.Row
        try:
            con.execute('PRAGMA foreign_keys=ON'); con.execute('PRAGMA synchronous=FULL'); con.execute('BEGIN IMMEDIATE')
            yield con
            con.commit()
        except BaseException: con.rollback(); raise
        finally: con.close()
    def audit(self,c,now,action,lid,device=None): c.execute('INSERT INTO audit(at,action,license_id,device_id) VALUES(?,?,?,?)',(now,action,lid,device))
    def public(self): return {'kid':self.kid,'public_key':b64(self.sk.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))}
    def license(self,c,lid):
        row=c.execute('SELECT * FROM licenses WHERE id=?',(lid,)).fetchone(); require(row is not None,'not_found',404); return row
    def eligible(self,l,product,now):
        require(l['product']==product,'wrong_product',403)
        require(not l['revoked'],'license_revoked',403)
        require(l['expires_at'] is None or now<l['expires_at'],'license_expired',403)
    def lease(self,l,device,now):
        end=min(now+self.ttl,l['expires_at'] if l['expires_at'] is not None else MAX_TIME)
        require(end>now,'license_expired',403)
        claims=dict(schema=1,license_id=l['id'],product=l['product'],tier=l['tier'],features=json.loads(l['features']),issued_at=now,not_before=now,expires_at=end,device_id=device)
        return {'license_id':l['id'],'token':sign(self.sk,self.kid,claims),'expires_at':end,'server_time':now}
    def admin(self,auth):
        require(isinstance(auth,str) and auth.startswith('Bearer ') and credential(auth[7:]) and same(digest(auth[7:]),self.admin_hash),'unauthorized',401)
    def create(self,b):
        shape(b,('product','tier','features','seat_limit','expires_at'),('license_id',))
        require(scoped(b['product']) and scoped(b['tier']) and integer(b['seat_limit'],1,10000))
        f=b['features']; require(isinstance(f,list) and len(f)<=128 and all(scoped(x) for x in f) and len(f)==len(set(f)))
        now=self.now(); require(b['expires_at'] is None or integer(b['expires_at'],now+1,MAX_TIME))
        lid=b.get('license_id',str(uuid.uuid4())); require(scoped(lid)); code=secret()
        with self.tx() as c:
            require(c.execute('SELECT 1 FROM licenses WHERE id=?',(lid,)).fetchone() is None,'license_exists',409)
            c.execute('INSERT INTO licenses(id,product,tier,features,code_hash,seat_limit,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?)',(lid,b['product'],b['tier'],canonical(f),digest(code),b['seat_limit'],b['expires_at'],now)); self.audit(c,now,'license_created',lid)
        return {'license_id':lid,'activation_code':code} # shown once; never logged/stored raw
    def activate(self,b):
        shape(b,('activation_code','product','device_id','device_secret'))
        require(scoped(b['product']) and scoped(b['device_id']) and credential(b['activation_code']) and credential(b['device_secret']))
        now=self.now(); d=b['device_id']; hashed=digest(b['device_secret'])
        with self.tx() as c:
            l=c.execute('SELECT * FROM licenses WHERE code_hash=?',(digest(b['activation_code']),)).fetchone()
            require(l is not None,'invalid_activation',403); self.eligible(l,b['product'],now)
            lid=l['id']; old=c.execute('SELECT * FROM devices WHERE license_id=? AND device_id=?',(lid,d)).fetchone()
            if old:
                require(same(old['secret_hash'],hashed),'invalid_device',403)
                require(old['status']=='active','device_inactive',403)
                c.execute('UPDATE devices SET last_seen=? WHERE license_id=? AND device_id=?',(now,lid,d))
            else:
                seats=c.execute("SELECT count(*) FROM devices WHERE license_id=? AND status='active'",(lid,)).fetchone()[0]
                require(seats<l['seat_limit'],'seat_limit',409)
                c.execute('INSERT INTO devices VALUES(?,?,?,?,?,?)',(lid,d,hashed,'active',now,now)); self.audit(c,now,'device_activated',lid,d)
            return self.lease(l,d,now)
    def device_auth(self,c,b):
        shape(b,('license_id','product','device_id','device_secret'))
        require(all(scoped(b[k]) for k in ('license_id','product','device_id')) and credential(b['device_secret']))
        l=c.execute('SELECT * FROM licenses WHERE id=?',(b['license_id'],)).fetchone()
        d=c.execute('SELECT * FROM devices WHERE license_id=? AND device_id=?',(b['license_id'],b['device_id'])).fetchone()
        require(l is not None and d is not None and same(d['secret_hash'],digest(b['device_secret'])) and l['product']==b['product'],'invalid_device',403)
        return l,d
    def refresh(self,b):
        now=self.now()
        with self.tx() as c:
            l,d=self.device_auth(c,b); self.eligible(l,b['product'],now); require(d['status']=='active','device_inactive',403)
            c.execute('UPDATE devices SET last_seen=? WHERE license_id=? AND device_id=?',(now,l['id'],d['device_id']))
            return self.lease(l,d['device_id'],now)
    def deactivate(self,b):
        now=self.now()
        with self.tx() as c:
            l,d=self.device_auth(c,b)
            if d['status']=='active':
                c.execute("UPDATE devices SET status='released' WHERE license_id=? AND device_id=?",(l['id'],d['device_id'])); self.audit(c,now,'device_released',l['id'],d['device_id'])
        return {'released':True}
    def revoke(self,b):
        shape(b,('license_id',)); require(scoped(b['license_id'])); now=self.now()
        with self.tx() as c:
            l=self.license(c,b['license_id'])
            if not l['revoked']:
                c.execute('UPDATE licenses SET revoked=1 WHERE id=?',(l['id'],)); self.audit(c,now,'license_revoked',l['id'])
        return {'revoked':True}
    def revoke_device(self,b):
        shape(b,('license_id','device_id')); require(scoped(b['license_id']) and scoped(b['device_id'])); now=self.now()
        with self.tx() as c:
            self.license(c,b['license_id']); row=c.execute('SELECT status FROM devices WHERE license_id=? AND device_id=?',(b['license_id'],b['device_id'])).fetchone(); require(row is not None,'not_found',404)
            if row['status']!='revoked':
                c.execute("UPDATE devices SET status='revoked' WHERE license_id=? AND device_id=?",(b['license_id'],b['device_id'])); self.audit(c,now,'device_revoked',b['license_id'],b['device_id'])
        return {'revoked':True}
    def devices(self,b):
        shape(b,('license_id',)); require(scoped(b['license_id']))
        with self.tx() as c:
            l=self.license(c,b['license_id']); rows=c.execute('SELECT device_id,status,created_at,last_seen FROM devices WHERE license_id=? ORDER BY device_id',(l['id'],)).fetchall()
            return {'license_id':l['id'],'product':l['product'],'revoked':bool(l['revoked']),'seat_limit':l['seat_limit'],'devices':[dict(r) for r in rows]}
    def __call__(self,environ,start_response):
        status=200
        try:
            route=environ.get('PATH_INFO',''); method=environ.get('REQUEST_METHOD')
            if route=='/healthz' and method=='GET': result={'ok':True}
            else:
                require(method=='POST','method_not_allowed',405)
                routes={'/v1/activate':self.activate,'/v1/refresh':self.refresh,'/v1/deactivate':self.deactivate,'/v1/admin/licenses':self.create,'/v1/admin/devices':self.devices,'/v1/admin/revoke':self.revoke,'/v1/admin/revoke-device':self.revoke_device}
                require(route in routes,'not_found',404)
                if route.startswith('/v1/admin/'): self.admin(environ.get('HTTP_AUTHORIZATION',''))
                require(environ.get('CONTENT_TYPE','').split(';')[0].strip().lower()=='application/json','content_type',415)
                try: n=int(environ.get('CONTENT_LENGTH','0'))
                except ValueError: raise ApiError(400,'invalid_length')
                require(0<n<=MAX_BODY,'body_size',413)
                raw=environ['wsgi.input'].read(n); require(len(raw)==n)
                try: body=json.loads(raw.decode('utf-8'),object_pairs_hook=no_duplicates,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))
                except (ValueError,UnicodeError,RecursionError): raise ApiError(400,'invalid_json')
                result=routes[route](body)
        except ApiError as e: status=e.status; result={'error':e.code}
        except sqlite3.OperationalError: status=503; result={'error':'temporarily_unavailable'}
        except Exception: status=500; result={'error':'internal_error'}
        from http import HTTPStatus
        data=canonical(result).encode('utf-8')
        start_response(f'{status} {HTTPStatus(status).phrase}',[('Content-Type','application/json'),('Content-Length',str(len(data))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff')]); return [data]

def from_env():
    key=Path(os.environ['LK_SIGNING_KEY_FILE']); admin=Path(os.environ['LK_ADMIN_TOKEN_FILE'])
    for p in (key,admin):
        if p.is_symlink() or (os.name=='posix' and p.stat().st_mode&0o077): raise ValueError('secret files must be private')
    with key.open('rb') as f: raw=f.read(128).decode('ascii').strip()
    if not credential(raw): raise ValueError('invalid key')
    with admin.open('r',encoding='ascii') as f: token=f.read(128).strip()
    return Service(os.environ['LK_DB'],Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(raw+'=')),os.environ['LK_KEY_ID'],token,int(os.getenv('LK_LEASE_SECONDS','3600')))
