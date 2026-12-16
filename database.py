"""Master and tenant SQLite repositories for the multi-tenant KesKu app."""
from __future__ import annotations
import sqlite3
import secrets
import re
from pathlib import Path
from contextlib import contextmanager
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / 'instance'
TENANT_DIR = INSTANCE_DIR / 'tenants'
MASTER_DB = INSTANCE_DIR / 'master.db'

class SQLiteStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(str(self.path), timeout=20)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=20000')
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

class MasterDatabase(SQLiteStore):
    """Global identity, tenant lifecycle, and membership database."""
    def initialize(self):
        with self.connection() as c:
            c.executescript('''
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL COLLATE NOCASE UNIQUE,
              email TEXT NOT NULL COLLATE NOCASE UNIQUE, password_hash TEXT NOT NULL,
              platform_role TEXT NOT NULL DEFAULT 'user' CHECK(platform_role IN ('user','superadmin')),
              is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS tenants (
              id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
              category TEXT NOT NULL DEFAULT 'keluarga', status TEXT NOT NULL DEFAULT 'pending'
                CHECK(status IN ('pending','approved','rejected','suspended')),
              db_filename TEXT UNIQUE, access_token TEXT UNIQUE, created_by INTEGER NOT NULL,
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT, reviewed_by INTEGER,
              FOREIGN KEY(created_by) REFERENCES users(id), FOREIGN KEY(reviewed_by) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS memberships (
              id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, tenant_id TEXT NOT NULL,
              role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
              status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','pending','suspended')),
              joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
              UNIQUE(user_id,tenant_id), FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
              FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS audit_log (
              id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER, tenant_id TEXT,
              action TEXT NOT NULL, detail TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships(user_id,status);
            CREATE INDEX IF NOT EXISTS idx_tenants_status ON tenants(status,created_at);
            ''')
            # Safe schema migration for databases created before public tenant URLs.
            columns = {row['name'] for row in c.execute('PRAGMA table_info(tenants)').fetchall()}
            if 'access_token' not in columns:
                c.execute('ALTER TABLE tenants ADD COLUMN access_token TEXT')
            rows = c.execute("SELECT id FROM tenants WHERE status='approved' AND (access_token IS NULL OR access_token='')").fetchall()
            for row in rows:
                c.execute('UPDATE tenants SET access_token=? WHERE id=?', (secrets.token_urlsafe(32), row['id']))
            c.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_access_token ON tenants(access_token)')
            c.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_access_token_nocase
                ON tenants(access_token COLLATE NOCASE)
            """)

    def create_superadmin_if_missing(self, username, email, password):
        with self.connection() as c:
            exists = c.execute("SELECT 1 FROM users WHERE platform_role='superadmin' LIMIT 1").fetchone()
            if not exists:
                c.execute('INSERT INTO users(username,email,password_hash,platform_role) VALUES(?,?,? ,\'superadmin\')',
                          (username, email, generate_password_hash(password)))

    def create_user(self, username, email, password_hash):
        with self.connection() as c:
            cur = c.execute('INSERT INTO users(username,email,password_hash) VALUES(?,?,?)',
                            (username.strip(), email.strip().lower(), password_hash))
            return cur.lastrowid

    def get_user(self, username):
        with self.connection() as c:
            row = c.execute('SELECT * FROM users WHERE username=? OR email=?',
                            (username.strip(), username.strip().lower())).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id):
        with self.connection() as c:
            row = c.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
            return dict(row) if row else None

    def update_tenant_info(self, tenant_id, name, category):
        clean_name = name.strip()
        if len(clean_name) < 3:
            raise ValueError('Nama organisasi minimal 3 karakter.')
        if category not in ('keluarga','komunitas','organisasi'):
            raise ValueError('Jenis organisasi tidak valid.')
        with self.connection() as c:
            cur = c.execute(
                "UPDATE tenants SET name=?, category=? WHERE id=? AND status='approved'",
                (clean_name, category, tenant_id)
            )
            if cur.rowcount != 1:
                raise ValueError('Organisasi tidak ditemukan atau belum disetujui.')

    def create_tenant_request(self, tenant_id, name, slug, category, user_id):
        with self.connection() as c:
            c.execute('INSERT INTO tenants(id,name,slug,category,created_by) VALUES(?,?,?,?,?)',
                      (tenant_id, name.strip(), slug, category, user_id))
            c.execute("INSERT INTO memberships(user_id,tenant_id,role,status) VALUES(?,?,'owner','pending')",
                      (user_id, tenant_id))
            c.execute('INSERT INTO audit_log(actor_id,tenant_id,action,detail) VALUES(?,?,?,?)',
                      (user_id, tenant_id, 'tenant.requested', name.strip()))

    def tenant(self, tenant_id):
        with self.connection() as c:
            row = c.execute('SELECT * FROM tenants WHERE id=?', (tenant_id,)).fetchone()
            return dict(row) if row else None

    def public_tenant(self, access_token):
        with self.connection() as c:
            row = c.execute("SELECT * FROM tenants WHERE access_token=? AND status='approved'", (access_token,)).fetchone()
            return dict(row) if row else None

    def set_public_code(self, tenant_id, code):
        code = code.strip().upper()

        if not re.fullmatch(r'[A-Z0-9_-]{4,32}', code):
            raise ValueError(
                'Kode harus terdiri dari 4–32 karakter huruf, angka, - atau _.'
            )

        with self.connection() as c:
            try:
                cur = c.execute(
                    """UPDATE tenants
                    SET access_token=?
                    WHERE id=? AND status='approved'""",
                    (code, tenant_id)
                )

                if cur.rowcount != 1:
                    raise ValueError(
                        'Tenant tidak ditemukan atau belum disetujui.'
                    )

            except sqlite3.IntegrityError:
                raise ValueError('Kode tersebut sudah digunakan tenant lain.')

        return code

    def memberships_for_user(self, user_id):
        with self.connection() as c:
            rows = c.execute('''SELECT t.id AS tenant_id,t.name,t.category,t.status,m.role,m.status AS membership_status
              FROM memberships m JOIN tenants t ON t.id=m.tenant_id
              WHERE m.user_id=? ORDER BY t.name''', (user_id,)).fetchall()
            return [dict(r) for r in rows]

    def membership(self, user_id, tenant_id):
        with self.connection() as c:
            row = c.execute('''SELECT m.*,t.name AS tenant_name,t.status AS tenant_status,t.db_filename
              FROM memberships m JOIN tenants t ON t.id=m.tenant_id
              WHERE m.user_id=? AND m.tenant_id=?''', (user_id, tenant_id)).fetchone()
            return dict(row) if row else None

    def pending_tenants(self):
        with self.connection() as c:
            rows = c.execute('''SELECT t.*,u.username AS owner_username,u.email AS owner_email
              FROM tenants t JOIN users u ON u.id=t.created_by WHERE t.status='pending' ORDER BY t.created_at''').fetchall()
            return [dict(r) for r in rows]

    def all_tenants(self):
        with self.connection() as c:
            rows = c.execute('''SELECT t.*,u.username AS owner_username FROM tenants t
              JOIN users u ON u.id=t.created_by ORDER BY t.created_at DESC''').fetchall()
            return [dict(r) for r in rows]

    def approve_tenant(self, tenant_id, reviewer_id, db_filename):
        with self.connection() as c:
            c.execute(
                """UPDATE tenants
                SET status='approved',
                    db_filename=?,
                    access_token=NULL,
                    reviewed_at=CURRENT_TIMESTAMP,
                    reviewed_by=?
                WHERE id=? AND status='pending'""",
                (db_filename, reviewer_id, tenant_id)
            )
            c.execute("UPDATE memberships SET status='active' WHERE tenant_id=? AND role='owner'", (tenant_id,))
            c.execute('INSERT INTO audit_log(actor_id,tenant_id,action) VALUES(?,?,?)',
                      (reviewer_id, tenant_id, 'tenant.approved'))

    def reject_tenant(self, tenant_id, reviewer_id):
        with self.connection() as c:
            c.execute("UPDATE tenants SET status='rejected',reviewed_at=CURRENT_TIMESTAMP,reviewed_by=? WHERE id=? AND status='pending'",
                      (reviewer_id, tenant_id))
            c.execute("UPDATE memberships SET status='suspended' WHERE tenant_id=?", (tenant_id,))
            c.execute('INSERT INTO audit_log(actor_id,tenant_id,action) VALUES(?,?,?)',
                      (reviewer_id, tenant_id, 'tenant.rejected'))

    def add_member_by_username(self, tenant_id, username, role='member'):
        if role not in ('admin','member'): raise ValueError('Role tidak valid.')
        with self.connection() as c:
            user = c.execute('SELECT id FROM users WHERE username=? OR email=?',
                             (username.strip(), username.strip().lower())).fetchone()
            if not user: raise ValueError('Akun belum terdaftar. Minta anggota membuat akun terlebih dahulu.')
            c.execute("INSERT INTO memberships(user_id,tenant_id,role,status) VALUES(?,?,?,'active')",
                      (user['id'], tenant_id, role))
            return user['id']

    def members(self, tenant_id):
        with self.connection() as c:
            rows = c.execute('''SELECT u.id,u.username,u.email,m.role,m.status,m.joined_at
              FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=? ORDER BY m.role,u.username''',
              (tenant_id,)).fetchall()
            return [dict(r) for r in rows]

    def update_member(self, tenant_id, user_id, action):
        with self.connection() as c:
            if action == 'remove':
                c.execute("DELETE FROM memberships WHERE tenant_id=? AND user_id=? AND role!='owner'", (tenant_id,user_id))
            elif action in ('admin','member'):
                c.execute("UPDATE memberships SET role=? WHERE tenant_id=? AND user_id=? AND role!='owner'", (action,tenant_id,user_id))
            else: raise ValueError('Aksi tidak valid.')

    def audit(self, actor_id, tenant_id, action, detail=''):
        with self.connection() as c:
            c.execute('INSERT INTO audit_log(actor_id,tenant_id,action,detail) VALUES(?,?,?,?)',
                      (actor_id,tenant_id,action,detail))

class TenantDatabase(SQLiteStore):
    """One isolated SQLite database per approved tenant."""
    def initialize(self):
        with self.connection() as c:
            c.executescript('''
            CREATE TABLE IF NOT EXISTS iuran (
              id INTEGER PRIMARY KEY AUTOINCREMENT, tanggal TEXT NOT NULL, nama TEXT NOT NULL,
              bulan_iuran TEXT NOT NULL, jumlah INTEGER NOT NULL CHECK(jumlah>=0), akun TEXT DEFAULT '', keterangan TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS pemasukan_lain (
              id INTEGER PRIMARY KEY AUTOINCREMENT, tanggal TEXT NOT NULL, nama TEXT DEFAULT '',
              keterangan TEXT DEFAULT '', jumlah INTEGER NOT NULL CHECK(jumlah>=0), akun TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS pengeluaran (
              id INTEGER PRIMARY KEY AUTOINCREMENT, tanggal TEXT NOT NULL, nama TEXT DEFAULT '',
              keterangan TEXT NOT NULL, jumlah INTEGER NOT NULL CHECK(jumlah>=0), akun TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS anggota (
              id INTEGER PRIMARY KEY AUTOINCREMENT, nama TEXT NOT NULL UNIQUE COLLATE NOCASE
            );
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY,value TEXT NOT NULL);
            ''')
            c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('nominal_iuran','50000')")
            c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('akun_masuk','Kas,Transfer,Tunai')")
            c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('akun_keluar','Kas,Bank,Dompet')")

    def get_setting(self,key,default=None):
        with self.connection() as c:
            row=c.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchone()
            return row['value'] if row else default

    def set_setting(self,key,value):
        with self.connection() as c:
            c.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,str(value)))

    def list_records(self,table):
        if table not in {'iuran','pemasukan_lain','pengeluaran','anggota'}: raise ValueError('Tabel tidak diizinkan')
        with self.connection() as c:
            return [dict(r) for r in c.execute(f'SELECT * FROM {table} ORDER BY id')]

    def add_iuran(self,tanggal,nama,bulan_iuran,jumlah,keterangan=''):
        with self.connection() as c:
            c.execute('INSERT INTO iuran(tanggal,nama,bulan_iuran,jumlah,akun,keterangan) VALUES(?,?,?,?,?,?)',
                      (tanggal,nama,bulan_iuran,int(jumlah),'',keterangan))

    def add_income(self,tanggal,nama,keterangan,jumlah,akun):
        with self.connection() as c:
            c.execute('INSERT INTO pemasukan_lain(tanggal,nama,keterangan,jumlah,akun) VALUES(?,?,?,?,?)',(tanggal,nama,keterangan,int(jumlah),akun))

    def add_expense(self,tanggal,nama,keterangan,jumlah,akun):
        with self.connection() as c:
            c.execute('INSERT INTO pengeluaran(tanggal,nama,keterangan,jumlah,akun) VALUES(?,?,?,?,?)',(tanggal,nama,keterangan,int(jumlah),akun))

    def add_member(self,name):
        with self.connection() as c: c.execute('INSERT INTO anggota(nama) VALUES(?)',(name.strip(),))

    def update_member_name(self,index,new_name,sync_records=True):
        clean_name = new_name.strip()
        if not clean_name:
            raise ValueError('Nama anggota wajib diisi.')
        if not isinstance(index,int) or index<0:
            raise ValueError('Data tidak valid')
        with self.connection() as c:
            row=c.execute('SELECT id, nama FROM anggota ORDER BY id LIMIT 1 OFFSET ?',(index,)).fetchone()
            if not row: raise IndexError('Anggota tidak ditemukan')
            old_name = row['nama']
            dup=c.execute('SELECT id FROM anggota WHERE nama=? AND id!=?',(clean_name,row['id'])).fetchone()
            if dup:
                raise ValueError('Nama anggota sudah ada.')
            c.execute('UPDATE anggota SET nama=? WHERE id=?',(clean_name,row['id']))
            if sync_records and old_name != clean_name:
                c.execute('UPDATE iuran SET nama=? WHERE nama=?',(clean_name,old_name))
                c.execute('UPDATE pemasukan_lain SET nama=? WHERE nama=?',(clean_name,old_name))
                c.execute('UPDATE pengeluaran SET nama=? WHERE nama=?',(clean_name,old_name))

    def update_by_index(self,table,index,fields):
        if table not in {'iuran','pemasukan_lain','pengeluaran'} or not isinstance(index,int) or index<0:
            raise ValueError('Data tidak valid')
        allowed_cols = {
            'iuran': {'tanggal','nama','bulan_iuran','jumlah','akun','keterangan'},
            'pemasukan_lain': {'tanggal','nama','keterangan','jumlah','akun'},
            'pengeluaran': {'tanggal','nama','keterangan','jumlah','akun'},
        }[table]
        clean = {k: v for k, v in fields.items() if k in allowed_cols}
        if not clean:
            raise ValueError('Tidak ada kolom yang diperbarui')
        with self.connection() as c:
            row=c.execute(f'SELECT id FROM {table} ORDER BY id LIMIT 1 OFFSET ?',(index,)).fetchone()
            if not row: raise IndexError('Data tidak ditemukan')
            set_clause = ', '.join(f'{col}=?' for col in clean.keys())
            values = list(clean.values()) + [row['id']]
            c.execute(f'UPDATE {table} SET {set_clause} WHERE id=?', values)

    def delete_by_index(self,table,index):
        if table not in {'iuran','pemasukan_lain','pengeluaran','anggota'} or not isinstance(index,int) or index<0: raise ValueError('Data tidak valid')
        with self.connection() as c:
            row=c.execute(f'SELECT id FROM {table} ORDER BY id LIMIT 1 OFFSET ?',(index,)).fetchone()
            if not row: raise IndexError('Data tidak ditemukan')
            c.execute(f'DELETE FROM {table} WHERE id=?',(row['id'],))

    def iuran_paid(self,nama,bulan,tahun=''):
        key=f'{bulan}-{tahun}' if tahun else bulan
        with self.connection() as c:
            return bool(c.execute('SELECT 1 FROM iuran WHERE nama=? AND (bulan_iuran=? OR bulan_iuran=?) LIMIT 1',(nama,key,bulan)).fetchone())
