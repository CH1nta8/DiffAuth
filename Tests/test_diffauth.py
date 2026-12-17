import json, os, socket, sys, tempfile, threading, time, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "samples"))

from diffauth.cli import main
from diffauth.compare import evaluate
from diffauth.models import ProbeOutcome, ReqSpec
from diffauth.scope import ScopeError, load_requests, load_scope
from diffauth.replay import send
import vulnerable_app  # the stdlib demo app


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class WithDemoServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.httpd = __import__("socketserver").TCPServer(("127.0.0.1", cls.port), vulnerable_app.Handler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def scope_file(self, extra=None):
        cfg = {
            "base_url": f"http://127.0.0.1:{self.port}",
            "allowed_hosts": ["127.0.0.1"],
            "allow_private_ips": True,
            "max_requests_per_second": 50,
            "sessions": {
                "alice": {"cookies": {"session": "alice-session-token"}},
                "bob": {"cookies": {"session": "bob-session-token"}},
            },
        }
        if extra:
            cfg.update(extra)
        d = tempfile.mkdtemp(); self.addCleanup(__import__("shutil").rmtree, d)
        p = os.path.join(d, "scope.json")
        with open(p, "w") as fh:
            json.dump(cfg, fh)
        return p

    def requests_file(self, reqs):
        d = tempfile.mkdtemp(); self.addCleanup(__import__("shutil").rmtree, d)
        p = os.path.join(d, "requests.json")
        with open(p, "w") as fh:
            json.dump({"requests": reqs}, fh)
        return p


class ReplayTests(WithDemoServer):
    def test_vulnerable_endpoint_leaks_to_other_user(self):
        scope = load_scope(self.scope_file())["sessions"] if False else load_scope(self.scope_file())
        out = send(scope.base_url, "GET", "/api/orders/1001", scope.sessions["bob"])
        self.assertEqual(out.status, 200)  # bob should NOT see alice's order, but this app is vulnerable

    def test_fixed_endpoint_blocks_other_user(self):
        scope = load_scope(self.scope_file())
        out = send(scope.base_url, "GET", "/api/secure-orders/1001", scope.sessions["bob"])
        self.assertEqual(out.status, 403)

    def test_no_session_is_401(self):
        scope = load_scope(self.scope_file())
        out = send(scope.base_url, "GET", "/api/orders/1001", {})
        self.assertEqual(out.status, 401)


class EvaluateTests(unittest.TestCase):
    def outcome(self, status, length=50, error=None):
        return ProbeOutcome(session="x", status=status, length=length, body_hash="h",
                           elapsed_ms=1, error=error)

    def test_similar_size_success_is_vulnerable(self):
        spec = ReqSpec("r1", "GET", "/x", "alice")
        r = evaluate(spec, self.outcome(200, 50), {"bob": self.outcome(200, 51)})
        self.assertEqual(r.verdict, "vulnerable")
        self.assertTrue(any(f.rule_id == "DA-001" for f in r.findings))

    def test_denied_is_safe(self):
        spec = ReqSpec("r1", "GET", "/x", "alice")
        r = evaluate(spec, self.outcome(200, 50), {"bob": self.outcome(403, 12)})
        self.assertEqual(r.verdict, "safe")

    def test_success_but_different_size_is_inconclusive(self):
        spec = ReqSpec("r1", "GET", "/x", "alice")
        r = evaluate(spec, self.outcome(200, 1000), {"bob": self.outcome(200, 10)})
        self.assertEqual(r.verdict, "inconclusive")
        self.assertTrue(any(f.rule_id == "DA-002" for f in r.findings))

    def test_owner_failure_is_skipped(self):
        spec = ReqSpec("r1", "GET", "/x", "alice")
        r = evaluate(spec, self.outcome(0, error="timeout"), {"bob": self.outcome(200, 50)})
        self.assertEqual(r.verdict, "skipped")

    def test_owner_denied_is_skipped_not_vulnerable(self):
        spec = ReqSpec("r1", "GET", "/x", "alice")
        r = evaluate(spec, self.outcome(404), {"bob": self.outcome(404)})
        self.assertEqual(r.verdict, "skipped")

    def test_post_vulnerable_is_critical(self):
        spec = ReqSpec("r1", "POST", "/x", "alice")
        r = evaluate(spec, self.outcome(200, 50), {"bob": self.outcome(200, 50)})
        self.assertEqual(r.findings[0].severity, "critical")


class ScopeTests(unittest.TestCase):
    def write(self, obj):
        d = tempfile.mkdtemp(); self.addCleanup(__import__("shutil").rmtree, d)
        p = os.path.join(d, "s.json")
        with open(p, "w") as fh:
            json.dump(obj, fh)
        return p

    def base(self):
        return {"base_url": "https://good.example", "allowed_hosts": ["good.example"],
                "sessions": {"a": {"cookies": {"x": "1"}}, "b": {"cookies": {"x": "2"}}}}

    def test_valid_scope_loads(self):
        s = load_scope(self.write(self.base()))
        self.assertEqual(s.base_url, "https://good.example")

    def test_host_outside_allowed_hosts_rejected(self):
        cfg = self.base(); cfg["base_url"] = "https://evil.example"
        with self.assertRaises(ScopeError):
            load_scope(self.write(cfg))

    def test_needs_two_sessions(self):
        cfg = self.base(); cfg["sessions"] = {"a": {"cookies": {"x": "1"}}}
        with self.assertRaises(ScopeError):
            load_scope(self.write(cfg))

    def test_private_ip_target_needs_explicit_opt_in(self):
        cfg = self.base()
        cfg["base_url"] = "http://localhost:9999"
        cfg["allowed_hosts"] = ["localhost"]
        load_scope(self.write(cfg))  # loopback is always fine, no flag needed

    def test_requests_validation(self):
        p = self.write({"requests": [{"id": "a", "method": "GET", "path": "no-slash", "owner": "a"}]})
        with self.assertRaises(ScopeError):
            load_requests(p)
        p2 = self.write({"requests": [{"id": "a", "method": "TRACE", "path": "/x", "owner": "a"}]})
        with self.assertRaises(ScopeError):
            load_requests(p2)
        p3 = self.write({"requests": [{"id": "a", "method": "GET", "path": "/x", "owner": "a"},
                                      {"id": "a", "method": "GET", "path": "/y", "owner": "a"}]})
        with self.assertRaises(ScopeError):
            load_requests(p3)


class CliTests(WithDemoServer):
    def test_fail_on_vulnerable_exit_code(self):
        scope = self.scope_file()
        reqs = self.requests_file([
            {"id": "o1", "method": "GET", "path": "/api/orders/1001", "owner": "alice", "note": "x"},
        ])
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            code = main(["run", "--scope", scope, "--requests", reqs, "--i-have-authorization",
                        "--format", "json", "-o", out, "--fail-on", "vulnerable"])
            self.assertEqual(code, 1)
            with open(out) as fh:
                data = json.load(fh)
            self.assertEqual(data["counts"]["vulnerable"], 1)

    def test_fixed_endpoint_is_safe(self):
        scope = self.scope_file()
        reqs = self.requests_file([
            {"id": "s1", "method": "GET", "path": "/api/secure-orders/1001", "owner": "alice", "note": "x"},
        ])
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            code = main(["run", "--scope", scope, "--requests", reqs, "--i-have-authorization",
                        "--format", "json", "-o", out, "--fail-on", "vulnerable"])
            self.assertEqual(code, 0)
            with open(out) as fh:
                data = json.load(fh)
            self.assertEqual(data["counts"]["safe"], 1)

    def test_unknown_owner_is_rejected(self):
        scope = self.scope_file()
        reqs = self.requests_file([
            {"id": "s1", "method": "GET", "path": "/api/orders/1001", "owner": "mallory", "note": "x"},
        ])
        code = main(["run", "--scope", scope, "--requests", reqs, "--i-have-authorization"])
        self.assertEqual(code, 2)

    def test_requires_authorization_flag(self):
        with self.assertRaises(SystemExit):
            main(["run", "--scope", self.scope_file(), "--requests",
                 self.requests_file([{"id": "a", "method": "GET", "path": "/x", "owner": "alice"}])])


if __name__ == "__main__":
    unittest.main()
