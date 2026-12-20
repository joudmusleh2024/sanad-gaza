"""Sanad Gaza V2 local pilot. No payments or real beneficiary documents."""
import argparse
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
DB = os.environ.get('SANAD_DB', str(ROOT / 'sanad.sqlite3'))
ORIGIN = os.environ.get('SANAD_ORIGIN', 'http://127.0.0.1:8080')
SECURE = ORIGIN.startswith('https://')
REVIEW_CHECKS = ('guardian', 'need', 'duplicate')
TASK_KINDS = ('case_followup', 'report_preparation', 'support_followup')
ROLES = ('donor', 'reviewer', 'finance', 'admin', 'volunteer')

@contextmanager
def database():
    con = sqlite3.connect(DB, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    try:
        con.execute('BEGIN IMMEDIATE')
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

def init():
    Path(DB).parent.mkdir(parents=True, exist_ok=True)
    with database() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,password TEXT NOT NULL,role TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id TEXT REFERENCES users(id),csrf TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pledges(id TEXT PRIMARY KEY,owner TEXT REFERENCES users(id),program TEXT,amount INTEGER,period TEXT,created INTEGER);
        CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY,owner TEXT REFERENCES users(id),age_band TEXT,need TEXT,status TEXT,reviewer TEXT,created INTEGER);
        CREATE TABLE IF NOT EXISTS volunteers(id TEXT PRIMARY KEY,owner TEXT REFERENCES users(id),skill TEXT,availability TEXT,status TEXT);
        CREATE TABLE IF NOT EXISTS allocations(id TEXT PRIMARY KEY,case_id TEXT REFERENCES cases(id),amount INTEGER,creator TEXT REFERENCES users(id),status TEXT,approver TEXT,created INTEGER);
        CREATE TABLE IF NOT EXISTS case_reviews(case_id TEXT PRIMARY KEY REFERENCES cases(id),guardian INTEGER NOT NULL,need INTEGER NOT NULL,duplicate INTEGER NOT NULL,reason TEXT NOT NULL,created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,volunteer_id TEXT REFERENCES volunteers(id),kind TEXT NOT NULL,status TEXT NOT NULL,creator TEXT REFERENCES users(id),reviewer TEXT REFERENCES users(id),created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT,action TEXT,subject TEXT,created INTEGER);
        CREATE TABLE IF NOT EXISTS limits(bucket TEXT PRIMARY KEY,hits INTEGER,expires INTEGER);
        ''')
    try:
        os.chmod(DB, 0o600)
    except OSError:
        pass

def password_hash(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 600000).hex()
    return salt + ':' + digest

def verify_password(password, stored):
    salt, digest = stored.split(':')
    candidate = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 600000).hex()
    return hmac.compare_digest(candidate, digest)

def audit(c, actor, action, subject):
    c.execute('INSERT INTO audit(actor,action,subject,created) VALUES(?,?,?,?)', (actor, action, subject, int(time.time())))

def uid(prefix):
    return prefix + '-' + secrets.token_hex(6).upper()

class Problem(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code

def text_field(data, key, choices=None):
    value = data.get(key)
    if not isinstance(value, str) or not value or len(value) > 160 or (choices and value not in choices):
        raise Problem(400, 'invalid_' + key)
    return value

def cents(data):
    amount = data.get('amount_cents')
    if type(amount) is not int or not 100 <= amount <= 10000000:
        raise Problem(400, 'invalid_amount')
    return amount

class Handler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        # No request bodies, passwords, cookies, or email addresses in logs.
        pass

    def end_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if SECURE:
            self.send_header('Strict-Transport-Security', 'max-age=31536000')
        super().end_headers()

    def reply(self, code, data, cookie=None):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith('/api/'):
            return self.api('GET', path)
        # Never expose database, source, tests, dotfiles or directory listings.
        allowed = {'/': 'index.html', '/index.html': 'index.html', '/app.js': 'app.js', '/styles.css': 'styles.css', '/hero.jpg': 'hero.jpg', '/tour.js': 'tour.js'}
        if path not in allowed:
            return self.reply(404, {'error': 'not_found'})
        self.path = '/' + allowed[path]
        super().do_GET()

    def do_HEAD(self):
        return self.reply(405, {'error': 'method_not_allowed'})

    def do_POST(self):
        self.api('POST', urlparse(self.path).path)

    def session(self, c, required=True):
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get('Cookie', ''))
            token = jar['sanad_session'].value if 'sanad_session' in jar else ''
        except Exception:
            token = ''
        session = c.execute('SELECT s.*,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE token=? AND expires>?', (hashlib.sha256(token.encode()).hexdigest(), int(time.time()))).fetchone()
        if required and session is None:
            raise Problem(401, 'login_required')
        return session

    def cookie(self, token, age=28800):
        return f'sanad_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}' + ('; Secure' if SECURE else '')

    def api(self, method, path):
        try:
            if method == 'POST':
                if self.headers.get('Origin') != ORIGIN:
                    raise Problem(403, 'origin_denied')
                if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
                    raise Problem(415, 'json_required')
                try:
                    length = int(self.headers.get('Content-Length', '0'))
                except ValueError:
                    raise Problem(400, 'invalid_body')
                if not 1 <= length <= 4096:
                    raise Problem(413, 'body_too_large')
                try:
                    data = json.loads(self.rfile.read(length))
                except (ValueError, UnicodeError):
                    raise Problem(400, 'invalid_json')
                if not isinstance(data, dict):
                    raise Problem(400, 'invalid_body')
            else:
                data = {}
            with database() as c:
                if path == '/api/health' and method == 'GET':
                    return self.reply(200, {'version': 2, 'release': '2.1', 'payments_enabled': False, 'mode': 'pilot', 'beneficiary_data': 'pseudonymous-only'})
                if path == '/api/transparency' and method == 'GET':
                    return self.reply(200, {'currency': 'USD', 'received_cents': 0, 'disbursed_cents': 0, 'verified_deliveries': 0, 'reports': [], 'payments_enabled': False})
                if path in ('/api/register', '/api/login') and method == 'POST':
                    # Persist limiter before any error rollback; never put credentials in bucket.
                    bucket = self.client_address[0] + ':auth'
                    now = int(time.time())
                    row = c.execute('SELECT * FROM limits WHERE bucket=?', (bucket,)).fetchone()
                    if row and row['expires'] > now and row['hits'] >= 20:
                        raise Problem(429, 'try_later')
                    hits = row['hits'] + 1 if row and row['expires'] > now else 1
                    expires = row['expires'] if row and row['expires'] > now else now + 900
                    c.execute('INSERT OR REPLACE INTO limits VALUES(?,?,?)', (bucket, hits, expires))
                    c.commit()
                    c.execute('BEGIN IMMEDIATE')
                    email = text_field(data, 'email').strip().lower()
                    password = text_field(data, 'password')
                    if '@' not in email or len(password) < 12:
                        raise Problem(400, 'invalid_credentials_format')
                    if path == '/api/register':
                        user_id = uid('USR')
                        try:
                            c.execute('INSERT INTO users VALUES(?,?,?,?)', (user_id, email, password_hash(password), 'donor'))
                        except sqlite3.IntegrityError:
                            raise Problem(409, 'account_unavailable')
                        audit(c, user_id, 'account_registered', user_id)
                    else:
                        user = c.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
                        # Equal-cost verification for unknown users.
                        fallback = '0'*32 + ':' + '0'*64
                        if not verify_password(password, user['password'] if user else fallback) or user is None:
                            raise Problem(401, 'invalid_credentials')
                        user_id = user['id']
                    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
                    c.execute('DELETE FROM sessions WHERE expires<?', (now,))
                    c.execute('INSERT INTO sessions VALUES(?,?,?,?)', (hashlib.sha256(token.encode()).hexdigest(), user_id, csrf, now + 28800))
                    c.commit()
                    return self.reply(200, {'ok': True, 'csrf': csrf}, self.cookie(token))
                s = self.session(c)
                actor = s['user_id']
                if method == 'POST' and not hmac.compare_digest(self.headers.get('X-CSRF-Token', ''), s['csrf']):
                    raise Problem(403, 'csrf_denied')
                if path == '/api/me' and method == 'GET':
                    return self.reply(200, {'id': actor, 'email': s['email'], 'role': s['role'], 'csrf': s['csrf']})
                if path == '/api/logout' and method == 'POST':
                    c.execute('DELETE FROM sessions WHERE token=?', (s['token'],))
                    c.commit()
                    return self.reply(200, {'ok': True}, self.cookie('', 0))
                if path == '/api/pledges':
                    if method == 'GET':
                        return self.reply(200, {'items': [dict(r) for r in c.execute('SELECT id,program,amount,period,created FROM pledges WHERE owner=? ORDER BY created DESC', (actor,))]})
                    item_id = uid('INTENT')
                    c.execute('INSERT INTO pledges VALUES(?,?,?,?,?,?)', (item_id, actor, text_field(data, 'program', ['sponsorship', 'zakat', 'sadaqah']), cents(data), text_field(data, 'period', ['once', 'monthly']), int(time.time())))
                    audit(c, actor, 'unfunded_intent_created', item_id)
                elif path == '/api/cases':
                    if method == 'GET':
                        if s['role'] in ('reviewer', 'admin', 'finance'):
                            rows = c.execute('SELECT id,age_band,need,status,created,EXISTS(SELECT 1 FROM case_reviews r WHERE r.case_id=cases.id ) AS review_ready FROM cases ORDER BY created DESC')
                        else:
                            rows = c.execute('SELECT id,age_band,need,status,created,EXISTS(SELECT 1 FROM case_reviews r WHERE r.case_id=cases.id ) AS review_ready FROM cases WHERE owner=?', (actor,))
                        return self.reply(200, {'items': [dict(r) for r in rows]})
                    if data.get('consent') is not True:
                        raise Problem(400, 'consent_required')
                    # Reject extra fields so identity documents cannot enter this pilot.
                    if set(data) - {'age_band', 'need', 'consent'}:
                        raise Problem(400, 'pseudonymous_fields_only')
                    item_id = uid('CASE')
                    c.execute('INSERT INTO cases VALUES(?,?,?,?,?,?,?)', (item_id, actor, text_field(data, 'age_band', ['0-5', '6-12', '13-17']), text_field(data, 'need', ['basic', 'education', 'health']), 'pending', None, int(time.time())))
                    audit(c, actor, 'case_submitted', item_id)
                elif path == '/api/cases/reopen' and method == 'POST':
                    if s['role'] != 'admin':
                        raise Problem(403, 'role_denied')
                    item_id = text_field(data, 'id')
                    case = c.execute('SELECT * FROM cases WHERE id=?', (item_id,)).fetchone()
                    if not case:
                        raise Problem(404, 'not_found')
                    if case['status'] not in ('eligible', 'rejected') or c.execute('SELECT 1 FROM case_reviews WHERE case_id=?', (item_id,)).fetchone():
                        raise Problem(409, 'review_upgrade_not_required')
                    c.execute('UPDATE cases SET status=?,reviewer=NULL WHERE id=?', ('pending', item_id))
                    audit(c, actor, 'legacy_case_reopened_for_checklist', item_id)
                elif path == '/api/cases/review' and method == 'POST':
                    if s['role'] not in ('reviewer', 'admin'):
                        raise Problem(403, 'role_denied')
                    item_id = text_field(data, 'id')
                    case = c.execute('SELECT * FROM cases WHERE id=?', (item_id,)).fetchone()
                    if not case:
                        raise Problem(404, 'not_found')
                    if case['owner'] == actor:
                        raise Problem(403, 'self_review_denied')
                    if case['status'] != 'pending':
                        raise Problem(409, 'already_reviewed')
                    status = text_field(data, 'status', ['eligible', 'rejected'])
                    checks = data.get('checks')
                    if not isinstance(checks, dict) or set(checks) != set(REVIEW_CHECKS) or any(type(v) is not bool for v in checks.values()):
                        raise Problem(400, 'review_checks_required')
                    reason = text_field(data, 'reason', ['criteria_met', 'missing_evidence', 'outside_scope'])
                    if status == 'eligible' and (not all(checks.values()) or reason != 'criteria_met'):
                        raise Problem(400, 'incomplete_review')
                    if status == 'rejected' and reason == 'criteria_met':
                        raise Problem(400, 'invalid_review_reason')
                    c.execute('INSERT INTO case_reviews VALUES(?,?,?,?,?,?)', (item_id, int(checks['guardian']), int(checks['need']), int(checks['duplicate']), reason, int(time.time())))
                    c.execute('UPDATE cases SET status=?,reviewer=? WHERE id=?', (status, actor, item_id))
                    audit(c, actor, 'pilot_case_' + status, item_id)
                elif path == '/api/volunteers':
                    if method == 'GET':
                        if s['role'] == 'admin':
                            rows = c.execute('SELECT id,skill,availability,status FROM volunteers')
                        else:
                            rows = c.execute('SELECT id,skill,availability,status FROM volunteers WHERE owner=?', (actor,))
                        return self.reply(200, {'items': [dict(r) for r in rows]})
                    if c.execute('SELECT id FROM volunteers WHERE owner=?', (actor,)).fetchone():
                        raise Problem(409, 'already_registered')
                    item_id = uid('VOL')
                    c.execute('INSERT INTO volunteers VALUES(?,?,?,?,?)', (item_id, actor, text_field(data, 'skill', ['field', 'reports', 'support']), text_field(data, 'availability', ['weekly', 'monthly']), 'pending'))
                    audit(c, actor, 'volunteer_registered', item_id)
                elif path == '/api/volunteers/assign' and method == 'POST':
                    if s['role'] != 'admin':
                        raise Problem(403, 'role_denied')
                    item_id = text_field(data, 'id')
                    status = text_field(data, 'status', ['active', 'paused'])
                    if not c.execute('SELECT id FROM volunteers WHERE id=?', (item_id,)).fetchone():
                        raise Problem(404, 'not_found')
                    c.execute('UPDATE volunteers SET status=? WHERE id=?', (status, item_id))
                    audit(c, actor, 'volunteer_' + status, item_id)
                elif path == '/api/tasks':
                    if method == 'GET':
                        if s['role'] == 'admin':
                            rows = c.execute('SELECT id,volunteer_id,kind,status,creator,created FROM tasks ORDER BY created DESC')
                        else:
                            rows = c.execute('SELECT t.id,t.volunteer_id,t.kind,t.status,t.created FROM tasks t JOIN volunteers v ON v.id=t.volunteer_id WHERE v.owner=? ORDER BY t.created DESC', (actor,))
                        return self.reply(200, {'items': [dict(r) for r in rows]})
                    if s['role'] != 'admin':
                        raise Problem(403, 'role_denied')
                    volunteer_id = text_field(data, 'volunteer_id')
                    volunteer = c.execute('SELECT * FROM volunteers WHERE id=? AND status=?', (volunteer_id, 'active')).fetchone()
                    if not volunteer:
                        raise Problem(409, 'active_volunteer_required')
                    if volunteer['owner'] == actor:
                        raise Problem(403, 'self_assignment_denied')
                    item_id = uid('TASK')
                    c.execute('INSERT INTO tasks VALUES(?,?,?,?,?,?,?)', (item_id, volunteer_id, text_field(data, 'kind', TASK_KINDS), 'assigned', actor, None, int(time.time())))
                    audit(c, actor, 'task_assigned', item_id)
                elif path in ('/api/tasks/submit', '/api/tasks/review') and method == 'POST':
                    item_id = text_field(data, 'id')
                    task = c.execute('SELECT t.*,v.owner,v.status AS volunteer_status FROM tasks t JOIN volunteers v ON v.id=t.volunteer_id WHERE t.id=?', (item_id,)).fetchone()
                    if not task:
                        raise Problem(404, 'not_found')
                    if path.endswith('/submit'):
                        if task['owner'] != actor:
                            raise Problem(404, 'not_found')
                        if task['volunteer_status'] != 'active':
                            raise Problem(409, 'active_volunteer_required')
                        if task['status'] != 'assigned':
                            raise Problem(409, 'invalid_task_transition')
                        c.execute('UPDATE tasks SET status=? WHERE id=?', ('submitted', item_id))
                        audit(c, actor, 'task_submitted', item_id)
                    else:
                        if s['role'] != 'admin' or task['owner'] == actor:
                            raise Problem(403, 'role_denied')
                        if task['status'] != 'submitted':
                            raise Problem(409, 'invalid_task_transition')
                        status = text_field(data, 'status', ['completed', 'assigned'])
                        c.execute('UPDATE tasks SET status=?,reviewer=? WHERE id=?', (status, actor, item_id))
                        audit(c, actor, 'task_' + ('completed' if status == 'completed' else 'returned'), item_id)
                elif path == '/api/allocations':
                    if s['role'] not in ('finance', 'admin'):
                        raise Problem(403, 'role_denied')
                    if method == 'GET':
                        return self.reply(200, {'items': [dict(r) for r in c.execute('SELECT * FROM allocations')]})
                    case_id = text_field(data, 'case_id')
                    case = c.execute("SELECT cases.* FROM cases JOIN case_reviews r ON r.case_id=cases.id WHERE cases.id=? AND cases.status=? AND r.reason='criteria_met' AND r.guardian=1 AND r.need=1 AND r.duplicate=1", (case_id, 'eligible')).fetchone()
                    if not case:
                        raise Problem(409, 'eligible_case_required')
                    item_id = uid('PLAN')
                    c.execute('INSERT INTO allocations VALUES(?,?,?,?,?,?,?)', (item_id, case_id, cents(data), actor, 'pending', None, int(time.time())))
                    audit(c, actor, 'unfunded_plan_created', item_id)
                elif path == '/api/allocations/approve' and method == 'POST':
                    if s['role'] not in ('finance', 'admin'):
                        raise Problem(403, 'role_denied')
                    item_id = text_field(data, 'id')
                    plan = c.execute('SELECT * FROM allocations WHERE id=?', (item_id,)).fetchone()
                    if not plan:
                        raise Problem(404, 'not_found')
                    if plan['creator'] == actor:
                        raise Problem(403, 'second_approver_required')
                    if plan['status'] != 'pending':
                        raise Problem(409, 'already_reviewed')
                    c.execute('UPDATE allocations SET status=?,approver=? WHERE id=?', ('approved_unfunded', actor, item_id))
                    audit(c, actor, 'unfunded_plan_approved', item_id)
                elif path == '/api/audit' and method == 'GET':
                    if s['role'] not in ('finance', 'admin'):
                        raise Problem(403, 'role_denied')
                    return self.reply(200, {'items': [dict(r) for r in c.execute('SELECT * FROM audit ORDER BY seq DESC LIMIT 200')]})
                else:
                    raise Problem(404, 'not_found')
                c.commit()
                self.reply(200, {'ok': True, 'id': item_id, 'payments_enabled': False})
        except Problem as e:
            self.reply(e.status, {'error': e.code})
        except Exception:
            self.reply(500, {'error': 'server_error'})

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--create-user', metavar='EMAIL')
    parser.add_argument('--role', choices=ROLES, default='admin')
    args = parser.parse_args()
    init()
    if args.create_user:
        password = getpass.getpass('Password (12+ characters): ')
        if len(password) < 12:
            raise SystemExit('Password too short')
        with database() as c:
            identity = uid('USR')
            c.execute('INSERT INTO users VALUES(?,?,?,?)', (identity, args.create_user.strip().lower(), password_hash(password), args.role))
            audit(c, 'local-bootstrap', 'role_created_' + args.role, identity)
        print('User created; no password stored in logs.')
    else:
        os.chdir(ROOT)
        print(f'Sanad V2 pilot: http://127.0.0.1:{args.port}; payments disabled')
        ThreadingHTTPServer(('127.0.0.1', args.port), Handler).serve_forever()

if __name__ == '__main__':
    main()
