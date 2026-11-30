"""SIM-CPL pilot server for local or hosted staging; not production-hardened."""
import json, sqlite3, os, secrets, hashlib, hmac, time, getpass, re, html, threading, unicodedata
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
ROOT=Path(__file__).resolve().parent
DB=Path(os.environ.get('SIMCPL_DB',str(ROOT/'private'/'simcpl.sqlite3')))
LOCK=threading.RLock(); ATTEMPTS={}
PORT=int(os.environ.get('PORT','8765'))
CLOUD=os.environ.get('SIMCPL_CLOUD')=='1'
ORIGIN=(os.environ.get('SIMCPL_ORIGIN') or os.environ.get('RENDER_EXTERNAL_URL') or '').rstrip('/')
COOKIE_SECURITY='; Secure' if CLOUD else ''
BIND='0.0.0.0' if CLOUD else '127.0.0.1'
if CLOUD and (not ORIGIN.startswith('https://') or not os.environ.get('SIMCPL_DB')):
 raise SystemExit('Cloud requires HTTPS origin and persistent SIMCPL_DB path.')
def db():
 c=sqlite3.connect(DB,timeout=15); c.row_factory=sqlite3.Row; return c
def init():
 DB.parent.mkdir(parents=True,exist_ok=True)
 with db() as c:
  c.executescript('CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, salt TEXT NOT NULL, digest TEXT NOT NULL, role TEXT NOT NULL, programs TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, username TEXT NOT NULL, csrf TEXT NOT NULL, expires INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS campus(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, payload TEXT NOT NULL); CREATE TABLE IF NOT EXISTS audit(at INTEGER, username TEXT, action TEXT);')
  for table,col,decl in [('users','status',"TEXT NOT NULL DEFAULT 'active'"),('users','must_change','INTEGER NOT NULL DEFAULT 0'),('sessions','last_seen','INTEGER NOT NULL DEFAULT 0')]:
   if col not in [r['name'] for r in c.execute('PRAGMA table_info('+table+')')]:c.execute('ALTER TABLE '+table+' ADD COLUMN '+col+' '+decl)
  c.execute('CREATE TABLE IF NOT EXISTS program_codes(program TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE COLLATE NOCASE)')
  c.execute('INSERT OR IGNORE INTO campus VALUES(1,0,?)',((ROOT/'seed.json').read_text(),))
  sync_codes(c,get_campus(c)[1])
 try: os.chmod(DB,0o600)
 except OSError: pass
def password(p,s):return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()
def create_user(c,u,p,role,programs):
 u=u.strip().lower()
 if not re.fullmatch(r'[a-z0-9_.@-]{3,100}',u) or not 12<=len(p)<=256: raise ValueError('Username 3–100 karakter; password minimal 12 karakter.')
 salt=secrets.token_hex(16); c.execute('INSERT INTO users(username,salt,digest,role,programs,enabled) VALUES(?,?,?,?,?,1)',(u,salt,password(p,salt),role,json.dumps(programs)))
def get_campus(c):
 r=c.execute('SELECT revision,payload FROM campus WHERE id=1').fetchone();return r['revision'],json.loads(r['payload'])
def scope(campus,u):
 if u['role']=='admin': return campus
 ids=set(json.loads(u['programs'])); p=[x for x in campus['programs'] if x['id'] in ids]; f={x['faculty'] for x in p}
 return {**campus,'programs':p,'faculties':[x for x in campus['faculties'] if x['id'] in f],'activeProgram':p[0]['id'] if p else None}
def audit(c,u,action):c.execute('INSERT INTO audit VALUES(?,?,?)',(int(time.time()),u,action))
def validate(v):
 if not isinstance(v,dict) or v.get('schema')!=4 or not isinstance(v.get('name'),str) or not v['name'].strip():raise ValueError('Format data tidak valid')
 fs=v.get('faculties');ps=v.get('programs')
 if not isinstance(fs,list) or not isinstance(ps,list) or not fs or not ps:raise ValueError('Fakultas dan prodi wajib ada')
 fi=[f['id'] for f in fs];pi=[p['id'] for p in ps]
 if len(set(fi))!=len(fi) or len(set(pi))!=len(pi) or v.get('activeProgram') not in pi:raise ValueError('ID organisasi tidak valid')
 for f in fs:
  if not all(isinstance(f.get(k),str) and f[k].strip() for k in ('id','name','short')):raise ValueError('Fakultas tidak valid')
 for p in ps:
  b=p['book']; ws=b['workspaces']
  if p['faculty'] not in fi or not isinstance(p.get('name'),str) or not p['name'].strip() or b['schema']!=3 or not isinstance(ws,dict) or b['activeKey'] not in ws:raise ValueError('Data prodi tidak valid')
  for x in ws.values():
   if x.get('version')!=2 or not all(isinstance(x.get(k),list) for k in ('cpls','courses','rows','students','cqi')) or not all(isinstance(x.get(k),dict) for k in ('scores','enrollments')):raise ValueError('Data periode tidak valid')
 return v
def sync_codes(c,v):
 for p in v['programs']:
  if c.execute('SELECT 1 FROM program_codes WHERE program=?',(p['id'],)).fetchone():continue
  f=next(x for x in v['faculties'] if x['id']==p['faculty'])
  def clean(x):return re.sub('[^A-Z0-9]','',unicodedata.normalize('NFKD',x).upper())
  base={'math':'FMIPA-PMAT','bio':'FMIPA-BIO','chem':'FMIPA-KIM'}.get(p['id'],(clean(f['short'])[:12] or 'FAK')+'-'+(clean(p['name'])[:16] or 'PRODI'))
  code=base;i=2
  while c.execute('SELECT 1 FROM program_codes WHERE code=?',(code,)).fetchone():code=base+'-'+str(i);i+=1
  c.execute('INSERT INTO program_codes VALUES(?,?)',(p['id'],code))
def codes(c,v):
 active={p['id'] for p in v['programs']}
 return {r['program']:r['code'] for r in c.execute('SELECT * FROM program_codes') if r['program'] in active}
def scoped_name(c,id,name):
 r=c.execute('SELECT code FROM program_codes WHERE program=?',(id,)).fetchone()
 if not r:raise ValueError('Kode prodi tidak valid')
 prefix=r['code'].lower()+'.'; name=name.strip().lower()
 if not re.fullmatch(r'[a-z0-9_.-]{3,70}',name):raise ValueError('ID username minimal 3 karakter, tanpa spasi')
 return name if name.startswith(prefix) else prefix+name
LOGIN_STYLE="""<style>*{box-sizing:border-box}body{margin:0;font:15px system-ui;color:#19334f;background:#edf3fa;display:grid;place-items:center;min-height:100vh;padding:24px}.box{background:white;max-width:480px;width:100%;padding:36px;border-radius:18px;box-shadow:0 15px 45px #17375b20;border-top:5px solid #235bc9}label{display:block;margin:14px 0 6px;font-weight:600}input,button{width:100%;padding:12px;font:inherit;border:1px solid #cbd9e9;border-radius:8px}button{margin-top:20px;background:#235bc9;color:white;border:0;font-weight:700;cursor:pointer}small,p{color:#536a83}h1{margin-bottom:0}.err{color:#b42318}.note{background:#eef5ff;padding:12px;border-radius:8px}a{color:#235bc9}</style>"""
PASSWORD_UI = """<style>.pw-wrap{position:relative}.pw-wrap input{padding-right:84px}.pw-wrap button{position:absolute;right:4px;top:4px;width:auto;margin:0;padding:8px 10px;background:#eef4fc;color:#235bc9;border:1px solid #cbd9e9;font-size:12px}</style><script>document.querySelectorAll('input[type=password]').forEach(function(i){var w=document.createElement('div');w.className='pw-wrap';i.before(w);w.append(i);var b=document.createElement('button');b.type='button';b.textContent='Tampilkan';b.setAttribute('aria-label','Tampilkan password');b.setAttribute('aria-pressed','false');b.onclick=function(){var on=i.type==='password';i.type=on?'text':'password';b.textContent=on?'Sembunyikan':'Tampilkan';b.setAttribute('aria-label',b.textContent+' password');b.setAttribute('aria-pressed',String(on));};w.append(b);});</script>"""
def form_page(title,body,msg=''):
 return '<!doctype html><html lang="id"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SIM-CPL | '+html.escape(title)+'</title>'+LOGIN_STYLE+'<main class="box"><img width="72" alt="UNIBA" src="/logo"><p>UNIVERSITAS PGRI BANYUWANGI</p><h1>'+html.escape(title)+'</h1>'+body+'<p class="err">'+html.escape(msg)+'</p><small>SIM-CPL · v3.3 · Pilot Cloud</small></main>'+PASSWORD_UI+'</html>'
def login_page(msg=''):
 return form_page('Masuk SIM-CPL','<p>Masukkan username lengkap dan password pribadi. Akun prodi langsung menuju ruang evaluasi.</p><form method="post" action="/login"><label>Username</label><input name="username" autocomplete="username" required placeholder="fmipa-pmat.nama"><label>Password</label><input type="password" name="password" autocomplete="current-password" required><button>Masuk</button></form><p><a href="/register">Ajukan pendaftaran akun</a></p><p class="note">Pendaftaran tidak otomatis memberikan akses. Administrator harus menyetujui akun.</p>',msg)
def register_page(msg=''):
 return form_page('Pengajuan akun','<p>Gunakan kode prodi yang diberikan admin. Kode adalah identitas, bukan password bersama.</p><form method="post" action="/register"><label>Kode prodi</label><input name="code" required placeholder="FMIPA-PMAT"><label>ID username pribadi</label><input name="username" required minlength="3" maxlength="70" placeholder="nama.anda"><label>Password pribadi</label><input name="password" type="password" required minlength="12" maxlength="256" autocomplete="new-password"><button>Ajukan pendaftaran</button></form><p><a href="/">Kembali ke login</a></p>',msg)
def change_page(u,msg=''):
 return form_page('Ganti password','<p>Gunakan password pribadi minimal 12 karakter. Password awal wajib diganti.</p><form method="post" action="/password"><input type="hidden" name="csrf" value="'+html.escape(u['csrf'])+'"><label>Password saat ini</label><input name="old" type="password" required autocomplete="current-password"><label>Password baru</label><input name="new" type="password" minlength="12" maxlength="256" required autocomplete="new-password"><label>Ulangi password baru</label><input name="confirm" type="password" required autocomplete="new-password"><button>Simpan password & masuk ulang</button></form>',msg)
def log_changes(c,u,old,new):
 before={p['id']:p for p in old['programs']};after={p['id']:p for p in new['programs']}
 if old['name']!=new['name'] or old['faculties']!=new['faculties'] or set(before)!=set(after):audit(c,u,'Ubah identitas / struktur organisasi')
 for id,p in after.items():
  prev=before.get(id,{});a=prev.get('book',{}).get('workspaces',{});b=p['book']['workspaces']
  if prev and (prev['name'],prev['faculty'])!=(p['name'],p['faculty']):audit(c,u,'Ubah identitas prodi '+p['name'])
  for k in sorted(set(a)|set(b)):
   if k not in a or k not in b:action='Buat periode' if k in b else 'Hapus periode'
   else:
    fields=[f for f in set(a[k])|set(b[k]) if a[k].get(f)!=b[k].get(f)]
    if not fields:continue
    action='Simpan '+', '.join(sorted(fields))
   audit(c,u,action+' | '+p['name']+' | '+k)
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def send(self,status,body,typ='application/json; charset=utf-8',cookie=None,location=None):
  if isinstance(body,dict) or isinstance(body,list):body=json.dumps(body,ensure_ascii=False)
  if isinstance(body,str):body=body.encode()
  self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer')
  if CLOUD:self.send_header('Strict-Transport-Security','max-age=31536000')
  if cookie:self.send_header('Set-Cookie',cookie+COOKIE_SECURITY)
  if location:self.send_header('Location',location)
  self.end_headers();self.wfile.write(body)
 def session(self,c):
  try:
   ck=SimpleCookie(self.headers.get('Cookie','')); tok=ck['simcpl_session'].value
   r=c.execute("SELECT u.*,s.csrf,s.token FROM sessions s JOIN users u ON u.username=s.username WHERE s.token=? AND s.expires>? AND u.enabled=1 AND u.status='active'",(tok,int(time.time()))).fetchone()
   if r:c.execute('UPDATE sessions SET last_seen=? WHERE token=?',(int(time.time()),tok))
   return r
  except (KeyError,ValueError):return None
 def body(self):
  n=int(self.headers.get('Content-Length','0'))
  limit=20_000_000 if urlparse(self.path).path=='/api/state' else 16_384
  if not 0<n<=limit:raise ValueError('Ukuran permintaan tidak valid')
  return self.rfile.read(n)
 def do_GET(self):
  path=urlparse(self.path).path
  if path=='/healthz':return self.send(200,{'ok':True})
  with db() as c:
   u=self.session(c)
   if path=='/logo':return self.send(200,(ROOT/'logo.png').read_bytes(),'image/png')
   if path=='/register':return self.send(200,register_page(),'text/html; charset=utf-8')
   if path=='/password' and u:return self.send(200,change_page(u),'text/html; charset=utf-8')
   if u and u['must_change']:return self.send(303,'','text/plain',location='/password')
   if path=='/':
    if not u:return self.send(200,login_page(),'text/html; charset=utf-8')
    rev,v=get_campus(c);v=scope(v,u)
    if not v['programs']:return self.send(403,'Belum ada prodi yang diberikan. Hubungi admin.','text/plain; charset=utf-8')
    boot=json.dumps({'campus':v,'revision':rev,'role':u['role'],'username':u['username'],'csrf':u['csrf'],'codes':codes(c,v)},ensure_ascii=True).replace('<','\\u003c')
    return self.send(200,(ROOT/'index.html').read_text().replace('/*BOOT*/null',boot,1),'text/html; charset=utf-8')
   if path=='/api/users':
    if not u or u['role']!='admin':return self.send(403,{'error':'Akses admin diperlukan'})
    now=int(time.time());return self.send(200,[{'username':x['username'],'role':x['role'],'programs':json.loads(x['programs']),'enabled':bool(x['enabled']),'status':x['status'],'sessions':c.execute('SELECT COUNT(*) FROM sessions WHERE username=? AND expires>?',(x['username'],now)).fetchone()[0],'last_seen':c.execute('SELECT MAX(last_seen) FROM sessions WHERE username=? AND expires>?',(x['username'],now)).fetchone()[0]} for x in c.execute('SELECT * FROM users ORDER BY username')])
   if path in ('/api/codes','/api/audit'):
    if not u or u['role']!='admin':return self.send(403,{'error':'Akses admin diperlukan'})
    if path=='/api/codes':return self.send(200,codes(c,get_campus(c)[1]))
    return self.send(200,[dict(r) for r in c.execute('SELECT * FROM audit ORDER BY rowid DESC LIMIT 500')])
   return self.send(404,{'error':'Tidak ditemukan'})
 def do_POST(self):
  path=urlparse(self.path).path
  try:
   origin=self.headers.get('Origin'); host=self.headers.get('Host'); expected=ORIGIN if CLOUD else ('http://'+host if host else '')
   if (CLOUD and origin!=expected) or (origin and origin!=expected):return self.send(403,{'error':'Origin tidak valid'})
   with LOCK,db() as c:
    if path=='/register':
     key=('register',self.client_address[0]);now=time.time();recent=[t for t in ATTEMPTS.get(key,[]) if now-t<60];ATTEMPTS[key]=recent
     if len(recent)>=10:return self.send(429,register_page('Terlalu banyak pengajuan. Coba lagi dalam satu menit.'),'text/html; charset=utf-8')
     recent.append(now)
     f=parse_qs(self.body().decode());code=f.get('code',[''])[0].strip().upper();name=f.get('username',[''])[0];pw=f.get('password',[''])[0]
     v=get_campus(c)[1];pid=next((k for k,vv in codes(c,v).items() if vv==code),None)
     if not pid:return self.send(400,register_page('Kode prodi tidak ditemukan. Hubungi administrator.'),'text/html; charset=utf-8')
     try:
      name=scoped_name(c,pid,name);create_user(c,name,pw,'user',[pid]);c.execute("UPDATE users SET enabled=0,status='pending' WHERE username=?",(name,));audit(c,name,'Ajukan pendaftaran | '+code);c.commit()
     except (ValueError,sqlite3.IntegrityError) as e:return self.send(400,register_page('Username sudah digunakan atau format tidak valid.'),'text/html; charset=utf-8')
     return self.send(200,login_page('Pengajuan '+name+' diterima. Tunggu persetujuan administrator.'),'text/html; charset=utf-8')
    if path=='/login':
     f=parse_qs(self.body().decode());name=f.get('username',[''])[0].strip().lower();p=f.get('password',[''])[0];key=self.client_address[0];now=time.time();a=[t for t in ATTEMPTS.get(key,[]) if now-t<60];ATTEMPTS[key]=a
     if len(a)>=10:return self.send(429,login_page('Terlalu banyak percobaan. Coba lagi dalam satu menit.'),'text/html; charset=utf-8')
     a.append(now);u=c.execute('SELECT * FROM users WHERE username=?',(name,)).fetchone();good=len(p)<=256 and hmac.compare_digest(password(p,u['salt'] if u else '00'*16),u['digest'] if u else '0'*128)
     if not u or not good:
      audit(c,name[:100],'Login gagal');c.commit();return self.send(401,login_page('Username atau password tidak sesuai.'),'text/html; charset=utf-8')
     if not u['enabled'] or u['status']!='active':
      audit(c,name,'Login ditolak | '+u['status']);c.commit();return self.send(403,login_page('Akses belum aktif atau telah dicabut. Hubungi administrator.'),'text/html; charset=utf-8')
     if u['role']=='user' and (len(json.loads(u['programs']))!=1 or not scope(get_campus(c)[1],u)['programs']):return self.send(403,login_page('Akun belum terikat ke satu prodi aktif.'),'text/html; charset=utf-8')
     token=secrets.token_urlsafe(32);c.execute('INSERT INTO sessions(token,username,csrf,expires,last_seen) VALUES(?,?,?,?,?)',(token,name,secrets.token_urlsafe(32),int(now)+8*3600,int(now)));audit(c,name,'Login berhasil');c.commit();return self.send(303,'','text/plain',cookie='simcpl_session='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800',location='/')
    u=self.session(c)
    if not u:return self.send(401,{'error':'Sesi berakhir'})
    if path=='/password':
     f=parse_qs(self.body().decode());old=f.get('old',[''])[0];new=f.get('new',[''])[0]
     if not hmac.compare_digest(f.get('csrf',[''])[0],u['csrf']) or len(old)>256 or not hmac.compare_digest(password(old,u['salt']),u['digest']) or not 12<=len(new)<=256 or new==old or new!=f.get('confirm',[''])[0]:return self.send(400,change_page(u,'Password lama, konfirmasi atau password baru tidak valid.'),'text/html; charset=utf-8')
     salt=secrets.token_hex(16);c.execute('UPDATE users SET salt=?,digest=?,must_change=0 WHERE username=?',(salt,password(new,salt),u['username']));c.execute('DELETE FROM sessions WHERE username=?',(u['username'],));audit(c,u['username'],'Ganti password');c.commit();return self.send(303,'','text/plain',location='/',cookie='simcpl_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict')
    if u['must_change']:return self.send(403,{'error':'Ganti password awal terlebih dahulu'})
    if not hmac.compare_digest(self.headers.get('X-CSRF',''),u['csrf']):return self.send(403,{'error':'Token sesi tidak valid'})
    if path=='/api/logout':c.execute('DELETE FROM sessions WHERE token=?',(u['token'],));audit(c,u['username'],'Logout');c.commit();return self.send(200,{'ok':True},cookie='simcpl_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict')
    data=json.loads(self.body());rev,v=get_campus(c)
    if path=='/api/state':
     original=json.loads(json.dumps(v))
     if data.get('revision')!=rev:return self.send(409,{'error':'Data berubah di sesi lain. Muat ulang; perubahan belum disimpan.'})
     new=validate(data['campus'])
     if u['role']=='admin':v=new
     else:
      allowed=scope(v,u); old={p['id']:p for p in allowed['programs']}; incoming={p['id']:p for p in new['programs']}
      if set(old)!=set(incoming) or new['name']!=v['name'] or new['faculties']!=allowed['faculties']:return self.send(403,{'error':'Pengaturan organisasi hanya untuk admin'})
      for id,p in incoming.items():
       if p['name']!=old[id]['name'] or p['faculty']!=old[id]['faculty']:return self.send(403,{'error':'Identitas prodi hanya untuk admin'})
       for k,w in p['book']['workspaces'].items():
        prior=old[id]['book']['workspaces'].get(k)
        if prior and any(w.get(f)!=prior.get(f) for f in ('threshold','goal')):return self.send(403,{'error':'Ambang dan target hanya untuk admin'})
       old[id]['book']=p['book']
     c.execute('UPDATE campus SET revision=?,payload=? WHERE id=1',(rev+1,json.dumps(v,ensure_ascii=False)));sync_codes(c,v);log_changes(c,u['username'],original,v);c.commit();return self.send(200,{'revision':rev+1})
    if path=='/api/event':
     page=data.get('page','');period=data.get('period','');pid=data.get('program','')
     if page not in ('dashboard','master','curriculum','matrix','scores','report','cqi','settings') or (page=='settings' and u['role']!='admin'):return self.send(400,{'error':'Aktivitas tidak valid'})
     p=next((x for x in scope(v,u)['programs'] if x['id']==pid),None)
     if not p:return self.send(403,{'error':'Akses ditolak'})
     audit(c,u['username'],'Buka '+page+' | '+p['name']+' | '+str(period)[:80]);c.commit();return self.send(200,{'ok':True})
    if path=='/api/codes':
     if u['role']!='admin':return self.send(403,{'error':'Akses admin diperlukan'})
     pid=data['program'];code=data['code'].strip().upper()
     if pid not in codes(c,v) or not re.fullmatch('[A-Z0-9][A-Z0-9-]{2,39}',code):raise ValueError('Kode 3–40 karakter: huruf, angka, tanda hubung')
     c.execute('UPDATE program_codes SET code=? WHERE program=?',(code,pid));audit(c,u['username'],'Ubah kode prodi '+pid+' menjadi '+code);c.commit();return self.send(200,{'ok':True})
    if path=='/api/users':
     if u['role']!='admin':return self.send(403,{'error':'Akses admin diperlukan'})
     ids=data.get('programs',[]);role=data.get('role','user');action=data.get('action','create');name=data.get('username','').strip().lower()
     if action in ('create','update'):
      if role not in ('admin','user') or not isinstance(ids,list) or not set(ids)<=set(p['id'] for p in v['programs']) or (role=='user' and len(ids)!=1):raise ValueError('Pilih tepat satu prodi untuk akun pengguna')
     if action=='create':
      if role=='user':name=scoped_name(c,ids[0],name)
      create_user(c,name,data['password'],role,ids);enabled=int(bool(data.get('enabled',True)));c.execute('UPDATE users SET must_change=1,enabled=?,status=? WHERE username=?',(enabled,'active' if enabled else 'revoked',name))
     else:
      if name==u['username']:raise ValueError('Tidak dapat menonaktifkan atau mengubah hak akun sendiri')
      prior=c.execute('SELECT * FROM users WHERE username=?',(name,)).fetchone()
      if not prior:raise ValueError('Akun tidak ditemukan')
      if action=='update':
       enabled=int(bool(data.get('enabled')));c.execute('UPDATE users SET role=?,programs=?,enabled=?,status=? WHERE username=?',(role,json.dumps(ids),enabled,'active' if enabled else 'revoked',name))
       if data.get('password'):
        pw=data['password'];salt=secrets.token_hex(16)
        if not 12<=len(pw)<=256:raise ValueError('Password minimal 12 karakter')
        c.execute('UPDATE users SET salt=?,digest=?,must_change=1 WHERE username=?',(salt,password(pw,salt),name))
      elif action=='approve':
       if prior['role']=='user' and (len(json.loads(prior['programs']))!=1 or not scope(v,prior)['programs']):raise ValueError('Tetapkan prodi yang valid dahulu')
       c.execute("UPDATE users SET enabled=1,status='active' WHERE username=?",(name,))
      elif action=='revoke':c.execute("UPDATE users SET enabled=0,status='revoked' WHERE username=?",(name,))
      elif action=='delete':c.execute('DELETE FROM users WHERE username=?',(name,))
      elif action!='kick':raise ValueError('Aksi tidak dikenal')
      c.execute('DELETE FROM sessions WHERE username=?',(name,))
     audit(c,u['username'],action+' akun '+name);c.commit();return self.send(200,{'ok':True,'username':name})
    return self.send(404,{'error':'Tidak ditemukan'})
  except (ValueError,KeyError,TypeError,sqlite3.IntegrityError) as e:return self.send(400,{'error':str(e) if isinstance(e,ValueError) else 'Data tidak valid atau username sudah digunakan'})
  except Exception:return self.send(500,{'error':'Kesalahan server; perubahan belum dipastikan tersimpan'})
if __name__=='__main__':
 init()
 with db() as c:
  if not c.execute("SELECT 1 FROM users WHERE role='admin' AND enabled=1").fetchone():
   u=os.environ.get('SIMCPL_ADMIN_USERNAME','admin.uniba').strip().lower()
   p=os.environ.get('SIMCPL_ADMIN_PASSWORD') or (getpass.getpass('Password admin awal (minimal 12 karakter): ') if not CLOUD else '')
   if not 12<=len(p)<=256:raise SystemExit('Set SIMCPL_ADMIN_PASSWORD as a private secret (12–256 characters).')
   create_user(c,u,p,'admin',[]);c.execute('UPDATE users SET must_change=1 WHERE username=?',(u,));audit(c,u,'Inisialisasi administrator');c.commit()
   print('Administrator dibuat; ganti password saat pertama masuk.')
 print(f'SIM-CPL listening on {BIND}:{PORT}',flush=True)
 ThreadingHTTPServer((BIND,PORT),Handler).serve_forever()
