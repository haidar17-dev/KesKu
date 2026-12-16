import os, re, secrets, time, uuid
from datetime import datetime
from functools import wraps
from pathlib import Path
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, abort, g, flash
from werkzeug.security import check_password_hash, generate_password_hash
from dotenv import load_dotenv
from database import MasterDatabase, TenantDatabase, INSTANCE_DIR, TENANT_DIR

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / '.env')
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE','0') == '1',
    PERMANENT_SESSION_LIFETIME=60*60*8,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)
master = MasterDatabase(INSTANCE_DIR / 'master.db')
master.initialize()
master.create_superadmin_if_missing(
    os.environ.get('SUPERADMIN_USERNAME','superadmin'),
    os.environ.get('SUPERADMIN_EMAIL','admin@kaskita.local'),
    os.environ.get('SUPERADMIN_PASSWORD','ChangeMe-Superadmin-2026!')
)

MONTHS = ['Jan','Feb','Mar','Apr','Mei','Jun','Jul','Agu','Sep','Okt','Nov','Des']

def csrf_token():
    if '_csrf_token' not in session: session['_csrf_token'] = secrets.token_urlsafe(32)
    return session['_csrf_token']

@app.before_request
def protect_and_resolve_tenant():
    if request.method == 'POST':
        expected = session.get('_csrf_token')
        supplied = request.headers.get('X-CSRFToken') or request.form.get('_csrf_token')
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            abort(400, description='Token keamanan tidak valid. Muat ulang halaman lalu coba kembali.')
    g.tenant_db = None
    g.public_access = False
    g.public_tenant = None
    tenant_id = session.get('tenant_id')
    user_id = session.get('user_id')
    if tenant_id and user_id:
        membership = master.membership(user_id, tenant_id)
        if (membership and membership['status'] == 'active' and membership['tenant_status'] == 'approved'
                and membership['db_filename']):
            # Resolve the filename from trusted master metadata, never from request input.
            filename = Path(membership['db_filename']).name
            if filename != membership['db_filename'] or not filename.endswith('.db'):
                abort(403)
            g.tenant_db = TenantDatabase(TENANT_DIR / filename)
            g.membership = membership
        else:
            session.pop('tenant_id', None)

@app.context_processor
def inject_globals():
    return {
        'is_admin': bool(not getattr(g, 'public_access', False) and getattr(g, 'membership', None) and g.membership['role'] in ('owner','admin')),
        'is_owner': bool(not getattr(g, 'public_access', False) and getattr(g, 'membership', None) and g.membership['role'] == 'owner'),
        'is_superadmin': bool(not getattr(g, 'public_access', False) and session.get('platform_role') == 'superadmin'),
        'logged_in': bool(session.get('user_id') and not getattr(g, 'public_access', False)),
        'public_access': bool(getattr(g, 'public_access', False)),
        'public_tenant_name': getattr(g, 'public_tenant', {}).get('name', '') if getattr(g, 'public_tenant', None) else '',
        'current_user': session.get('username',''),
        'current_tenant': getattr(g,'membership',{}).get('tenant_name','') if getattr(g,'membership',None) and not getattr(g, 'public_access', False) else '',
        'csrf_token': csrf_token(),
    }

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('user_id'): return redirect(url_for('login', next=request.path))
        return fn(*args, **kwargs)
    return wrapper

def tenant_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if not getattr(g,'tenant_db',None):
            return redirect(url_for('choose_tenant'))
        return fn(*args, **kwargs)
    return wrapper

def tenant_context_required(fn):
    """Allow an authenticated tenant session OR a resolved public read-only tenant URL."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not getattr(g, 'tenant_db', None):
            if session.get('user_id'):
                return redirect(url_for('choose_tenant'))
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapper


def resolve_public_tenant(token):
    tenant = master.public_tenant(token)
    if not tenant or not tenant.get('db_filename'):
        abort(404)
    filename = Path(tenant['db_filename']).name
    if filename != tenant['db_filename'] or not filename.endswith('.db'):
        abort(404)
    g.public_access = True
    g.public_tenant = tenant
    # Never carry a previously authenticated tenant role into this public context.
    g.membership = None
    g.tenant_db = TenantDatabase(TENANT_DIR / filename)
    return tenant

def admin_required(fn):
    @wraps(fn)
    @tenant_required
    def wrapper(*args, **kwargs):
        if getattr(g, 'public_access', False): abort(403)
        if g.membership['role'] not in ('owner','admin'): abort(403)
        return fn(*args, **kwargs)
    return wrapper

def owner_required(fn):
    @wraps(fn)
    @tenant_required
    def wrapper(*args, **kwargs):
        if getattr(g, 'public_access', False): abort(403)
        if g.membership['role'] != 'owner': abort(403)
        return fn(*args, **kwargs)
    return wrapper

def superadmin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get('platform_role') != 'superadmin': abort(403)
        return fn(*args, **kwargs)
    return wrapper

def db(): return g.tenant_db

def akun_list(key, default):
    raw = db().get_setting(key, default) or default
    return [x.strip() for x in raw.split(',') if x.strip()]

def slugify(value):
    slug = re.sub(r'[^a-z0-9]+','-',value.lower()).strip('-')[:48]
    return slug or 'organisasi'

def set_user_session(user):
    session.clear(); session.permanent = True
    session['user_id']=user['id']; session['username']=user['username']; session['platform_role']=user['platform_role']
    session['_csrf_token']=secrets.token_urlsafe(32)

def post_login_destination(user):
    if user['platform_role']=='superadmin': return url_for('platform_admin')
    memberships=master.memberships_for_user(user['id'])
    active=[m for m in memberships if m['status']=='approved' and m['membership_status']=='active']
    pending=[m for m in memberships if m['status']=='pending' or m['membership_status']=='pending']
    if len(active)==1:
        session['tenant_id']=active[0]['tenant_id']; return url_for('rekapan')
    if len(active)>1: return url_for('choose_tenant')
    if pending: return url_for('pending')
    return url_for('create_tenant')

@app.route('/')
def index():
    if not session.get('user_id'): return redirect(url_for('login'))
    if session.get('platform_role')=='superadmin': return redirect(url_for('platform_admin'))
    if session.get('tenant_id') and getattr(g,'tenant_db',None): return redirect(url_for('rekapan'))
    return redirect(post_login_destination(master.get_user_by_id(session['user_id'])))

@app.route('/register', methods=['GET','POST'])
def register():
    if session.get('user_id'): return redirect(url_for('create_tenant'))
    error=None
    if request.method=='POST':
        username=request.form.get('username','').strip(); email=request.form.get('email','').strip().lower()
        password=request.form.get('password',''); confirm=request.form.get('confirm_password','')
        tenant_name=request.form.get('tenant_name','').strip(); category=request.form.get('category','keluarga')
        if len(username)<3 or len(username)>40 or not re.fullmatch(r'[A-Za-z0-9_.-]+',username): error='Username minimal 3 karakter; gunakan huruf, angka, titik, garis bawah, atau tanda hubung.'
        elif not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email): error='Alamat email tidak valid.'
        elif len(password)<10: error='Password minimal 10 karakter.'
        elif password!=confirm: error='Konfirmasi password tidak sama.'
        elif len(tenant_name)<3: error='Nama keluarga atau komunitas minimal 3 karakter.'
        elif category not in ('keluarga','komunitas','organisasi'): error='Jenis organisasi tidak valid.'
        else:
            try:
                user_id=master.create_user(username,email,generate_password_hash(password))
                tenant_id=uuid.uuid4().hex
                slug=f"{slugify(tenant_name)}-{tenant_id[:8]}"
                master.create_tenant_request(tenant_id,tenant_name,slug,category,user_id)
                user=master.get_user(username); set_user_session(user)
                return redirect(url_for('pending'))
            except Exception as exc:
                error='Username atau email sudah digunakan.'
    return render_template('register.html',error=error)

@app.route('/login', methods=['GET','POST'])
def login():
    if session.get('user_id'): return redirect(url_for('index'))
    error=None
    if request.method=='POST':
        now=time.time(); attempts=[t for t in session.get('login_attempts',[]) if now-t<300]
        if len(attempts)>=8: error='Terlalu banyak percobaan. Tunggu beberapa menit.'
        else:
            user=master.get_user(request.form.get('username',''))
            if user and user['is_active'] and check_password_hash(user['password_hash'],request.form.get('password','')):
                set_user_session(user)
                return redirect(post_login_destination(user))
            attempts.append(now); session['login_attempts']=attempts
            error='Username/email atau password tidak sesuai.'
    return render_template('login.html',error=error)

@app.route('/logout',methods=['POST'])
@login_required
def logout():
    session.clear(); return redirect(url_for('login'))

@app.route('/pending')
@login_required
def pending():
    memberships=master.memberships_for_user(session['user_id'])
    return render_template('pending.html',memberships=memberships)

@app.route('/tenants')
@login_required
def choose_tenant():
    if session.get('platform_role')=='superadmin': return redirect(url_for('platform_admin'))
    memberships=master.memberships_for_user(session['user_id'])
    return render_template('tenant_select.html',memberships=memberships)

@app.route('/tenant/switch',methods=['POST'])
@login_required
def switch_tenant():
    tenant_id=request.form.get('tenant_id','')
    membership=master.membership(session['user_id'],tenant_id)
    if not membership or membership['status']!='active' or membership['tenant_status']!='approved': abort(403)
    session['tenant_id']=tenant_id
    return redirect(url_for('rekapan'))

@app.route('/tenants/new',methods=['GET','POST'])
@login_required
def create_tenant():
    if session.get('platform_role')=='superadmin': abort(403)
    error=None
    if request.method=='POST':
        name=request.form.get('tenant_name','').strip(); category=request.form.get('category','keluarga')
        if len(name)<3: error='Nama minimal 3 karakter.'
        elif category not in ('keluarga','komunitas','organisasi'): error='Jenis organisasi tidak valid.'
        else:
            tid=uuid.uuid4().hex; slug=f'{slugify(name)}-{tid[:8]}'
            master.create_tenant_request(tid,name,slug,category,session['user_id'])
            master.audit(session['user_id'],tid,'tenant.requested',name)
            return redirect(url_for('pending'))
    return render_template('create_tenant.html',error=error)

@app.route('/platform/admin')
@superadmin_required
def platform_admin():
    return render_template('platform_admin.html',pending_tenants=master.pending_tenants(),tenants=master.all_tenants())

@app.route('/platform/tenant/<tenant_id>/review',methods=['POST'])
@superadmin_required
def review_tenant(tenant_id):
    tenant=master.tenant(tenant_id)
    if not tenant or tenant['status']!='pending': abort(404)
    action=request.form.get('action')
    if action=='approve':
        filename=f'tenant_{tenant_id}.db'
        # UUID-derived path; no user-supplied filesystem path is accepted.
        tenant_db=TenantDatabase(TENANT_DIR / filename); tenant_db.initialize()
        master.approve_tenant(tenant_id,session['user_id'],filename)
    elif action=='reject': master.reject_tenant(tenant_id,session['user_id'])
    else: abort(400)
    return redirect(url_for('platform_admin'))

@app.route('/tenant/public-access', methods=['GET', 'POST'])
@owner_required
def public_access_settings():
    tenant = master.tenant(session['tenant_id'])

    if not tenant or tenant['status'] != 'approved':
        abort(404)

    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'set_code':
            code = request.form.get('access_code', '').strip().upper()

            try:
                master.set_public_code(session['tenant_id'], code)

                master.audit(
                    session['user_id'],
                    session['tenant_id'],
                    'tenant.public_code_changed'
                )

                flash('Kode akses publik berhasil disimpan.', 'success')

            except ValueError as e:
                flash(str(e), 'error')

        else:
            abort(400)

        return redirect(url_for('public_access_settings'))

    tenant = master.tenant(session['tenant_id'])

    public_url = None

    if tenant.get('access_token'):
        public_url = url_for(
            'public_rekapan',
            token=tenant['access_token'],
            _external=True
        )

    return render_template(
        'public_access.html',
        public_url=public_url,
        access_code=tenant.get('access_token') or ''
    )


@app.route('/k/<token>')
def public_rekapan(token):
    resolve_public_tenant(token)
    return render_template('rekapan.html', is_admin=False, data_api_url=url_for('public_api_data', token=token))


@app.route('/k/<token>/api/data')
def public_api_data(token):
    resolve_public_tenant(token)
    return api_data_response()


@app.route('/tenant/members',methods=['GET','POST'])
@owner_required
def manage_members():
    msg=None; error=None
    if request.method=='POST':
        action=request.form.get('action')
        try:
            if action=='add':
                role=request.form.get('role','member')
                master.add_member_by_username(session['tenant_id'],request.form.get('username',''),role)
                master.audit(session['user_id'],session['tenant_id'],'membership.added',request.form.get('username',''))
                msg='Anggota berhasil ditambahkan.'
            elif action in ('remove','admin','member'):
                uid=int(request.form.get('user_id','0'))
                master.update_member(session['tenant_id'],uid,action)
                master.audit(session['user_id'],session['tenant_id'],f'membership.{action}',str(uid))
                msg='Perubahan anggota berhasil disimpan.'
        except Exception as exc: error=str(exc) if isinstance(exc,ValueError) else 'Tidak dapat memproses anggota. Pastikan akun sudah terdaftar dan belum menjadi anggota.'
    return render_template('members.html',members=master.members(session['tenant_id']),msg=msg,error=error)

@app.route('/pemasukan',methods=['GET','POST'])
@admin_required
def input_pemasukan():
    store=db(); msg=''
    if request.method=='POST':
        try:
            kategori=request.form.get('kategori'); tanggal=request.form.get('tanggal',''); nama=request.form.get('nama','').strip()
            jumlah=int(request.form.get('jumlah') or 0); ket=request.form.get('keterangan','').strip()
            if not tanggal or not nama or jumlah<0: raise ValueError('Lengkapi tanggal, nama, dan jumlah yang valid.')
            if kategori=='iuran':
                bulan_list=request.form.getlist('bulan_iuran'); tahun=request.form.get('tahun_iuran','')
                if not bulan_list: raise ValueError('Pilih minimal satu bulan iuran.')
                per_bulan=jumlah//len(bulan_list)
                for bulan in bulan_list: store.add_iuran(tanggal,nama,f'{bulan}-{tahun}' if tahun else bulan,per_bulan,ket)
            else: store.add_income(tanggal,nama,ket,jumlah,request.form.get('akun',''))
            msg='success'
        except Exception as e: msg=str(e)
    year=datetime.now().year; anggota=[r['nama'] for r in store.list_records('anggota')]
    return render_template('pemasukan.html',msg=msg,nominal=int(store.get_setting('nominal_iuran','50000')),anggota=anggota,
        akun_masuk_list=akun_list('akun_masuk','Kas,Transfer,Tunai'),tahun_list=range(year-2,year+2),tahun_sekarang=year)

@app.route('/pengeluaran',methods=['GET','POST'])
@admin_required
def input_pengeluaran():
    store=db(); msg=''
    if request.method=='POST':
        try:
            jumlah=int(request.form.get('jumlah') or 0)
            if jumlah<0 or not request.form.get('tanggal') or not request.form.get('keterangan','').strip(): raise ValueError('Tanggal, uraian, dan jumlah yang valid wajib diisi.')
            store.add_expense(request.form.get('tanggal',''),request.form.get('nama','').strip(),request.form.get('keterangan','').strip(),jumlah,request.form.get('akun',''))
            msg='success'
        except Exception as e: msg=str(e)
    return render_template('pengeluaran.html',msg=msg,akun_list=akun_list('akun_keluar','Kas,Bank,Dompet'))

@app.route('/anggota',methods=['GET','POST'])
@admin_required
def kelola_anggota():
    store=db(); msg=''
    if request.method=='POST':
        try:
            aksi=request.form.get('aksi')
            if aksi=='tambah':
                nama=request.form.get('nama','').strip()
                if not nama: raise ValueError('Nama anggota wajib diisi.')
                store.add_member(nama)
            elif aksi=='edit':
                idx=int(request.form.get('index','-1'))
                nama_baru=request.form.get('nama','').strip()
                sync_records=request.form.get('sync_records')=='1'
                store.update_member_name(idx,nama_baru,sync_records=sync_records)
            elif aksi=='hapus':
                store.delete_by_index('anggota',int(request.form.get('index','-1')))
            msg='success'
        except Exception as e: msg=str(e)
    anggota=[{'Nama':r['nama']} for r in store.list_records('anggota')]
    return render_template('anggota.html',anggota=anggota,msg=msg)

@app.route('/settings',methods=['GET','POST'])
@admin_required
def settings():
    store=db(); msg=''
    tenant=master.tenant(session['tenant_id'])
    if request.method=='POST':
        try:
            nominal=int(request.form.get('nominal_iuran') or 0)
            if nominal<0: raise ValueError('Nominal tidak boleh negatif.')
            store.set_setting('nominal_iuran',nominal)
            store.set_setting('akun_masuk',request.form.get('akun_masuk','Kas,Transfer,Tunai'))
            store.set_setting('akun_keluar',request.form.get('akun_keluar','Kas,Bank,Dompet'))
            if g.membership['role']=='owner' and request.form.get('tenant_name') is not None:
                tenant_name=request.form.get('tenant_name','').strip()
                category=request.form.get('category',tenant.get('category','keluarga'))
                master.update_tenant_info(session['tenant_id'],tenant_name,category)
                master.audit(session['user_id'],session['tenant_id'],'tenant.updated',tenant_name)
                tenant=master.tenant(session['tenant_id'])
            msg='success'
        except Exception as e: msg=str(e)
    return render_template('settings.html',nominal=int(store.get_setting('nominal_iuran','50000')),
        akun_masuk=store.get_setting('akun_masuk','Kas,Transfer,Tunai'),akun_keluar=store.get_setting('akun_keluar','Kas,Bank,Dompet'),
        tenant=tenant,msg=msg)

@app.route('/rekapan')
@tenant_required
def rekapan(): return render_template('rekapan.html',is_admin=g.membership['role'] in ('owner','admin'),data_api_url=url_for('api_data'))

@app.route('/api/data')
@tenant_context_required
def api_data():
    return api_data_response()

def api_data_response():
    store=db(); iuran=store.list_records('iuran'); income=store.list_records('pemasukan_lain'); expense=store.list_records('pengeluaran')
    anggota=[r['nama'] for r in store.list_records('anggota')]
    def normalize(rows):
        return [{'Tanggal':r.get('tanggal') or '', 'Nama':r.get('nama') or '', 'Jumlah':int(r.get('jumlah') or 0),
          'Akun':r.get('akun') or '', 'Keterangan':r.get('keterangan') or '', 'Bulan_Iuran':r.get('bulan_iuran') or '', '_origIndex':i}
          for i,r in enumerate(rows)]
    iuran_n=normalize(iuran); income_n=normalize(income); expense_n=normalize(expense)
    masuk=sum(x['Jumlah'] for x in iuran_n)+sum(x['Jumlah'] for x in income_n); keluar=sum(x['Jumlah'] for x in expense_n)
    return jsonify({
      'iuran':iuran_n,'pemasukan_lain':income_n,'pengeluaran':expense_n,'anggota':anggota,
      'akun_masuk_list':akun_list('akun_masuk','Kas,Transfer,Tunai'),
      'akun_keluar_list':akun_list('akun_keluar','Kas,Bank,Dompet'),
      'nominal_iuran':int(store.get_setting('nominal_iuran','50000')),'total_masuk':masuk,'total_keluar':keluar,'saldo':masuk-keluar
    })

@app.route('/api/delete',methods=['POST'])
@admin_required
def delete_row():
    data=request.get_json(silent=True) or {}; table_map={'Iuran':'iuran','PemasukanLain':'pemasukan_lain','Pengeluaran':'pengeluaran'}
    table=table_map.get(data.get('sheet'))
    if not table: return jsonify({'error':'Tabel tidak valid'}),400
    try: db().delete_by_index(table,int(data.get('index')))
    except (ValueError,IndexError,TypeError): return jsonify({'error':'Data tidak ditemukan'}),404
    return jsonify({'ok':True})

@app.route('/api/update',methods=['POST'])
@admin_required
def update_row():
    data=request.get_json(silent=True) or {}
    table_map={'Iuran':'iuran','PemasukanLain':'pemasukan_lain','Pengeluaran':'pengeluaran'}
    table=table_map.get(data.get('sheet'))
    if not table: return jsonify({'error':'Tabel tidak valid'}),400
    try:
        idx=int(data.get('index'))
        tanggal=str(data.get('tanggal','')).strip()
        nama=str(data.get('nama','')).strip()
        keterangan=str(data.get('keterangan','')).strip()
        akun=str(data.get('akun','')).strip()
        jumlah=int(data.get('jumlah'))
        if not tanggal or jumlah<0:
            return jsonify({'error':'Tanggal dan jumlah yang valid wajib diisi.'}),400
        if table=='iuran':
            if not nama:
                return jsonify({'error':'Nama anggota wajib diisi.'}),400
            bulan=str(data.get('bulan','')).strip()
            tahun=str(data.get('tahun','')).strip()
            bulan_iuran=f'{bulan}-{tahun}' if (bulan and tahun) else (bulan or str(data.get('bulan_iuran','')).strip())
            if not bulan_iuran:
                return jsonify({'error':'Bulan iuran wajib diisi.'}),400
            fields={'tanggal':tanggal,'nama':nama,'bulan_iuran':bulan_iuran,'jumlah':jumlah,'akun':akun,'keterangan':keterangan}
        elif table=='pemasukan_lain':
            if not nama:
                return jsonify({'error':'Nama wajib diisi.'}),400
            fields={'tanggal':tanggal,'nama':nama,'akun':akun,'keterangan':keterangan,'jumlah':jumlah}
        else:
            if not keterangan:
                return jsonify({'error':'Uraian pengeluaran wajib diisi.'}),400
            fields={'tanggal':tanggal,'nama':nama,'akun':akun,'keterangan':keterangan,'jumlah':jumlah}
        db().update_by_index(table,idx,fields)
    except (ValueError,IndexError,TypeError):
        return jsonify({'error':'Data tidak valid atau tidak ditemukan.'}),400
    return jsonify({'ok':True})

@app.route('/api/check_iuran')
@tenant_required
def check_iuran():
    return jsonify({'sudah_bayar':db().iuran_paid(request.args.get('nama',''),request.args.get('bulan',''),request.args.get('tahun',''))})

@app.errorhandler(403)
def forbidden(_): return render_template('error.html',code=403,message='Akses ditolak. Anda tidak memiliki izin untuk halaman ini.'),403

@app.errorhandler(404)
def not_found(_): return render_template('error.html',code=404,message='Halaman atau data tidak ditemukan.'),404

if __name__=='__main__':
    app.run(host='127.0.0.1',port=int(os.environ.get('PORT',5000)),debug=os.environ.get('FLASK_DEBUG')=='1')
