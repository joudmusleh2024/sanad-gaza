import http.client
import importlib.util
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

spec = importlib.util.spec_from_file_location('server', Path(__file__).resolve().parents[1] / 'backend/server.py')
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

class PlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        server.DB = cls.temp.name + '/test.sqlite3'
        server.init()
        cls.http = ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
        cls.port = cls.http.server_port
        server.ORIGIN = 'http://127.0.0.1:' + str(cls.port)
        cls.thread = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()
        cls.thread.join()
        cls.temp.cleanup()

    def request(self, path, data=None, account=None, origin=None, csrf=True):
        conn = http.client.HTTPConnection('127.0.0.1', self.port)
        headers = {}
        if data is not None:
            headers['Content-Type'] = 'application/json'
            headers['Origin'] = origin or server.ORIGIN
        if account:
            headers['Cookie'] = account[0]
            if csrf:
                headers['X-CSRF-Token'] = account[1]
        conn.request('POST' if data is not None else 'GET', path, json.dumps(data) if data is not None else None, headers)
        response = conn.getresponse()
        status = response.status
        cookie = response.getheader('Set-Cookie')
        raw = response.read()
        conn.close()
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = raw.decode()
        return status, payload, cookie

    def register(self, email=None):
        email = email or server.uid('test').lower() + '@example.invalid'
        status, body, cookie = self.request('/api/register', {'email': email, 'password': 'Test-only-pass-2026'})
        self.assertEqual(status, 200, body)
        return cookie.split(';')[0], body['csrf']

    def role(self, role):
        email = server.uid('operator').lower() + '@example.invalid'
        with server.database() as c:
            c.execute('INSERT INTO users VALUES(?,?,?,?)', (server.uid('USR'), email, server.password_hash('Test-only-pass-2026'), role))
        status, body, cookie = self.request('/api/login', {'email': email, 'password': 'Test-only-pass-2026'})
        self.assertEqual(status, 200, body)
        return cookie.split(';')[0], body['csrf']

    def setUp(self):
        with server.database() as c:
            c.execute('DELETE FROM limits')

    def test_01_donor_isolation_and_no_payments(self):
        a, b = self.register(), self.register()
        status, me, _ = self.request('/api/me', account=a)
        self.assertEqual(me['role'], 'donor')
        status, item, _ = self.request('/api/pledges', {'program': 'zakat', 'amount_cents': 2500, 'period': 'once'}, a)
        self.assertEqual(status, 200)
        self.assertFalse(item['payments_enabled'])
        self.assertEqual(len(self.request('/api/pledges', account=a)[1]['items']), 1)
        self.assertEqual(self.request('/api/pledges', account=b)[1]['items'], [])
        self.assertEqual(self.request('/api/pay', {}, a)[0], 404)
        self.assertEqual(self.request('/api/transparency')[1]['received_cents'], 0)

    def test_02_csrf_origin_and_auth(self):
        a = self.register()
        payload = {'program': 'sadaqah', 'amount_cents': 1000, 'period': 'once'}
        self.assertEqual(self.request('/api/pledges', payload, a, csrf=False)[0], 403)
        self.assertEqual(self.request('/api/pledges', payload, a, origin='https://attacker.invalid')[0], 403)
        self.assertEqual(self.request('/api/pledges')[0], 401)
        self.assertEqual(self.request('/api/audit', account=a)[0], 403)
        self.assertEqual(self.request('/api/allocations', account=a)[0], 403)
        self.assertEqual(self.request('/api/logout', {}, a)[0], 200)
        self.assertEqual(self.request('/api/me', account=a)[0], 401)

    def test_03_case_review_and_two_person_approval(self):
        donor, reviewer, finance, admin = self.register(), self.role('reviewer'), self.role('finance'), self.role('admin')
        data = {'age_band': '6-12', 'need': 'education', 'consent': True}
        self.assertEqual(self.request('/api/cases', {**data, 'name': 'NOT ALLOWED'}, donor)[0], 400)
        case = self.request('/api/cases', data, donor)[1]['id']
        self.assertEqual(self.request('/api/cases/review', {'id': case, 'status': 'eligible'}, donor)[0], 403)
        self.assertEqual(self.request('/api/cases/review', {'id': case, 'status': 'eligible', 'checks': {'guardian': True, 'need': True, 'duplicate': True}, 'reason': 'criteria_met'}, reviewer)[0], 200)
        self.assertEqual(self.request('/api/cases/review', {'id': case, 'status': 'rejected'}, reviewer)[0], 409)
        plan = self.request('/api/allocations', {'case_id': case, 'amount_cents': 6000}, finance)[1]['id']
        self.assertEqual(self.request('/api/allocations/approve', {'id': plan}, finance)[0], 403)
        self.assertEqual(self.request('/api/allocations/approve', {'id': plan}, admin)[0], 200)
        self.assertEqual(self.request('/api/allocations/approve', {'id': plan}, admin)[0], 409)
        logs = self.request('/api/audit', account=admin)[1]['items']
        self.assertTrue(any(row['action'] == 'unfunded_plan_approved' and row['subject'] == plan for row in logs))
        self.assertEqual(self.request('/api/transparency')[1]['verified_deliveries'], 0)

    def test_04_self_review_and_volunteers(self):
        admin = self.role('admin')
        case = self.request('/api/cases', {'age_band': '0-5', 'need': 'basic', 'consent': True}, admin)[1]['id']
        self.assertEqual(self.request('/api/cases/review', {'id': case, 'status': 'eligible'}, admin)[0], 403)
        donor, other = self.register(), self.register()
        vol = self.request('/api/volunteers', {'skill': 'reports', 'availability': 'weekly'}, donor)[1]['id']
        self.assertEqual(self.request('/api/volunteers', account=other)[1]['items'], [])
        self.assertEqual(self.request('/api/volunteers/assign', {'id': vol, 'status': 'active'}, donor)[0], 403)
        self.assertEqual(self.request('/api/volunteers/assign', {'id': vol, 'status': 'active'}, admin)[0], 200)
        self.assertEqual(self.request('/api/volunteers', account=donor)[1]['items'][0]['status'], 'active')

    def test_05_invalid_money_and_file_exposure(self):
        donor = self.register()
        for amount in [0, -1, True, 10.5, '1000', 10000001]:
            self.assertEqual(self.request('/api/pledges', {'program': 'sadaqah', 'amount_cents': amount, 'period': 'once'}, donor)[0], 400)
        for path in ['/sanad.sqlite3', '/backend/server.py', '/.git/config', '/tests/', '/../sanad.sqlite3']:
            self.assertEqual(self.request(path)[0], 404)
        with server.database() as c:
            stored = c.execute('SELECT password FROM users LIMIT 1').fetchone()[0]
        self.assertNotIn('Test-only-pass', stored)
        self.assertTrue(server.verify_password('Test-only-pass-2026', stored))

    def test_06_public_registration_cannot_choose_admin(self):
        status, body, cookie = self.request('/api/register', {'email': server.uid('x')+'@example.invalid', 'password': 'Test-only-pass-2026', 'role': 'admin'})
        self.assertEqual(status, 200)
        account = cookie.split(';')[0], body['csrf']
        self.assertEqual(self.request('/api/me', account=account)[1]['role'], 'donor')
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Strict', cookie)

    def test_07_review_requires_complete_checklist_and_preserves_legacy(self):
        donor, reviewer, finance, admin = self.register(), self.role('reviewer'), self.role('finance'), self.role('admin')
        case = self.request('/api/cases', {'age_band': '6-12', 'need': 'basic', 'consent': True}, donor)[1]['id']
        data = {'id': case, 'status': 'eligible', 'reason': 'criteria_met', 'checks': {'guardian': True, 'need': True, 'duplicate': True}}
        self.assertEqual(self.request('/api/cases/review', {'id': case, 'status': 'eligible'}, reviewer)[0], 400)
        self.assertEqual(self.request('/api/cases/review', {**data, 'checks': {**data['checks'], 'duplicate': False}}, reviewer)[0], 400)
        self.assertEqual(self.request('/api/cases/review', {**data, 'checks': {**data['checks'], 'guardian': 1}}, reviewer)[0], 400)
        self.assertEqual(self.request('/api/cases/review', {**data, 'reason': 'missing_evidence'}, reviewer)[0], 400)
        self.assertEqual(self.request('/api/cases', account=donor)[1]['items'][0]['status'], 'pending')
        # Upgrading an old DB keeps data, but old approvals without a checklist cannot fund new plans.
        with server.database() as c:
            c.execute('UPDATE cases SET status=? WHERE id=?', ('eligible', case))
        server.init()
        self.assertEqual(self.request('/api/allocations', {'case_id': case, 'amount_cents': 6000}, finance)[0], 409)
        self.assertEqual(self.request('/api/cases/reopen', {'id': case}, donor)[0], 403)
        self.assertEqual(self.request('/api/cases/reopen', {'id': case}, admin)[0], 200)
        self.assertEqual(self.request('/api/cases/review', data, reviewer)[0], 200)
        self.assertEqual(self.request('/api/cases', account=donor)[1]['items'][0]['review_ready'], 1)
        self.assertEqual(self.request('/api/cases/reopen', {'id': case}, admin)[0], 409)
        self.assertEqual(self.request('/api/allocations', {'case_id': case, 'amount_cents': 6000}, finance)[0], 200)

    def test_08_volunteer_tasks_isolation_transitions_and_review(self):
        donor, other, admin = self.register(), self.register(), self.role('admin')
        vol = self.request('/api/volunteers', {'skill': 'reports', 'availability': 'weekly'}, donor)[1]['id']
        data = {'volunteer_id': vol, 'kind': 'report_preparation'}
        self.assertEqual(self.request('/api/tasks', data, donor)[0], 403)
        self.assertEqual(self.request('/api/tasks', data, admin)[0], 409)
        self.request('/api/volunteers/assign', {'id': vol, 'status': 'active'}, admin)
        task = self.request('/api/tasks', data, admin)[1]['id']
        self.assertEqual(self.request('/api/tasks', account=other)[1]['items'], [])
        self.assertEqual(self.request('/api/tasks/submit', {'id': task}, other)[0], 404)
        self.assertEqual(self.request('/api/tasks/review', {'id': task, 'status': 'completed'}, admin)[0], 409)
        self.request('/api/volunteers/assign', {'id': vol, 'status': 'paused'}, admin)
        self.assertEqual(self.request('/api/tasks/submit', {'id': task}, donor)[0], 409)
        self.request('/api/volunteers/assign', {'id': vol, 'status': 'active'}, admin)
        self.assertEqual(self.request('/api/tasks/submit', {'id': task}, donor)[0], 200)
        self.assertEqual(self.request('/api/tasks/review', {'id': task, 'status': 'completed'}, donor)[0], 403)
        self.assertEqual(self.request('/api/tasks/review', {'id': task, 'status': 'assigned'}, admin)[0], 200)
        self.request('/api/tasks/submit', {'id': task}, donor)
        self.assertEqual(self.request('/api/tasks/review', {'id': task, 'status': 'completed'}, admin)[0], 200)
        self.assertEqual(self.request('/api/tasks/review', {'id': task, 'status': 'completed'}, admin)[0], 409)
        self.assertEqual(self.request('/api/tasks', account=donor)[1]['items'][0]['status'], 'completed')
        self.assertEqual(self.request('/api/transparency')[1]['disbursed_cents'], 0)

if __name__ == '__main__':
    unittest.main(verbosity=2)
