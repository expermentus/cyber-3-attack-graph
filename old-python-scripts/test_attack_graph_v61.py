import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import combined_graph_servers_8 as ag

V3_NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def det(qid="1", score=9.8, vector=V3_NET, port=443, **kw):
    d = {"QID": qid, "CVSS3_BASE": score, "CVSS3_VECTOR": vector}
    if port:
        d["PORT"] = port
    d.update(kw)
    return d


def host(i, ip, gw, dets, acs=1, external=False, extra_gw=None, **kw):
    net = [{"gatewayAddress": gw}] + ([{"gatewayAddress": extra_gw}] if extra_gw else [])
    a = {"assetId": i, "ip": ip, "acs": acs, "externalAttack": external,
         "network": net, "detections": dets}
    a.update(kw)
    return a


def entries(assets):
    R = ag.analyze(assets, verbose=False)
    return R, {R.node_labels[k] for k in R.ext_attack_set}


class Base(unittest.TestCase):
    def setUp(self):
        self._saved = dict(vars(ag.C))

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(ag.C, k, v)


class Parity(Base):
    """The v55 profile must yield exactly: externalAttack AND any AV:N."""

    def _assets(self):
        return [
            # closed port + no score + PR:H + fixed: strict drops all of these
            host(1, "10.0.1.1", "10.0.1.254",
                 [{"QID": "5", "CATEGORY": "Web server", "CVSS3_VECTOR": V3_NET}],
                 external=True, ports=[{"port": 22}]),
            host(2, "10.0.1.2", "10.0.1.254",
                 [det(vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", port=443)],
                 external=True),
            host(8, "10.0.1.8", "10.0.1.254",
                 [{"QID": "8", "CVSS3_VECTOR": V3_NET, "PORT": 443}], external=True),
            host(3, "10.0.1.3", "10.0.1.254", [det(STATUS="Fixed")], external=True),
            host(4, "10.0.1.4", "10.0.1.254", [det(TYPE="Info")], external=True),
            host(5, "10.0.1.5", "10.0.1.254",
                 [det(CVE=[f"CVE-2024-{i}" for i in range(12)])], external=True),
            # not external: never an entry
            host(6, "10.0.1.6", "10.0.1.254", [det()], external=False),
            # AV:L only: never an entry
            host(7, "10.0.1.7", "10.0.1.254",
                 [det(vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", port=None)],
                 external=True),
        ]

    def test_v55_profile_matches_rule(self):
        ag.apply_profile("v55")
        R, got = entries(self._assets())
        expected = {"10.0.1.1", "10.0.1.2", "10.0.1.3", "10.0.1.4", "10.0.1.5", "10.0.1.8"}
        self.assertEqual(got, expected)

    def test_strict_profile_is_smaller_subset(self):
        _R, got = entries(self._assets())
        self.assertEqual(got, set())

    def test_v55_rule_function_agrees(self):
        assets = self._assets()
        ag.apply_profile("v55")
        R, got = entries(assets)
        rule = {a["ip"] for a in assets if a["externalAttack"] and ag.v55_has_entry(a)}
        self.assertEqual(got, rule)

    def test_diagnostics_name_the_blocking_gate(self):
        assets = self._assets()
        R = ag.analyze(assets, verbose=False)      # strict
        buf = io.StringIO()
        with redirect_stdout(buf):
            ag.entry_report(assets, R)
        out = buf.getvalue()
        for phrase in ("service not confirmed listening", "needs privileges",
                       "detection dropped", "patch-rollup", "carries no score"):
            self.assertIn(phrase, out)

    def test_diagnostics_identical_under_v55(self):
        assets = self._assets()
        ag.apply_profile("v55")
        R = ag.analyze(assets, verbose=False)
        buf = io.StringIO()
        with redirect_stdout(buf):
            ag.entry_report(assets, R)
        self.assertIn("IDENTICAL", buf.getvalue())

    def test_v2_first_vector_order_under_v55(self):
        d = {"CVSS_VECTOR": "AV:L/AC:L/Au:N/C:P/I:P/A:P", "CVSS3_VECTOR": V3_NET,
             "CVSS3_BASE": 9.0}
        self.assertEqual(ag.attack_vector(d, ag._VECTOR_FIELDS_V55), "L")
        self.assertEqual(ag.attack_vector(d), "N")   # strict: v3 first


class NoPostCompromise(Base):
    def test_no_admin_or_credential_artifacts(self):
        ag.apply_profile("v55")
        assets = [
            host(1, "10.0.1.10", "10.0.1.1",
                 [det("1"), det("87383", 7.0, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                port=None)], external=True),
            host(2, "10.0.1.20", "10.0.1.1", [], acs=5, ports=[{"port": 445}]),
        ]
        R = ag.analyze(assets, verbose=False)
        # the target has no network-exploitable detection => no path
        self.assertIsNone(R.target_reports[0][1])
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "g.dot")
            ag.write_dot(R, out)
            with open(out) as fh:
                text = fh.read()
        self.assertNotIn("admin", text.lower())
        self.assertNotIn("privesc", text.lower())


class TwoSegmentPivot(Base):
    def assets(self, with_pivot=True):
        out = [host(1, "10.0.1.10", "10.0.1.1", [det("1")], external=True),
               host(3, "10.0.2.10", "10.0.2.1", [det("3", port=445)], acs=5)]
        if with_pivot:
            out.append(host(2, "10.0.1.11", "10.0.1.1", [det("2", port=445)], extra_gw="10.0.2.1"))
        return out

    def test_path_via_pivot(self):
        for profile in ("strict", "v55"):
            ag.apply_profile(profile)
            R = ag.analyze(self.assets(True), verbose=False)
            _hv, cost, _n, paths = R.target_reports[0]
            self.assertIsNotNone(cost)
            self.assertIn("10.0.1.11", [R.hop_name(p) for p in paths[0]])

    def test_no_pivot_no_path(self):
        self.assertIsNone(ag.analyze(self.assets(False), verbose=False).target_reports[0][1])

    def test_routing_file(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "r.json")
            with open(p, "w") as fh:
                fh.write('{"routes":[{"from":"10.0.1.1","to":"10.0.2.1"}]}')
            R = ag.analyze(self.assets(False), verbose=False, routes_path=p)
        self.assertIsNotNone(R.target_reports[0][1])


class ServiceMapping(Base):
    def test_protocol_and_product(self):
        snmp = {"QID": "6", "CATEGORY": "SNMP", "CVSS3_VECTOR": V3_NET}
        self.assertFalse(ag.network_exposure(snmp, [(161, "tcp", "", "")])[0])
        self.assertTrue(ag.network_exposure(snmp, [(161, "udp", "snmp", "")])[0])
        tc = {"QID": "7", "SOFTWARE": ["apache:tomcat"], "CVSS3_VECTOR": V3_NET}
        self.assertFalse(ag.network_exposure(tc, [(443, "tcp", "https", "microsoft-iis")])[0])
        self.assertTrue(ag.network_exposure(tc, [(8080, "tcp", "http", "apache tomcat 9")])[0])

    def test_external_ports_used_for_entry(self):
        a = host(1, "10.0.1.10", "10.0.1.1",
                 [{"QID": "5", "CATEGORY": "Web server", "CVSS3_BASE": 9.0, "CVSS3_VECTOR": V3_NET}],
                 external=True, ports=[{"port": 443}], externalPorts=[{"port": 22}])
        e = ag.evaluate_asset(a)
        self.assertIsNone(e.slots["entry"])
        self.assertIsNotNone(e.slots["lat"])


class Segments(Base):
    def test_vm_subnet_and_gateway_one_segment(self):
        a = host(1, "10.0.1.10", "10.0.1.1", [], vmNetwork={"state": "RUNNING", "subnet": "10.0.1.0/24"})
        self.assertEqual(len(ag.resolve_segments({"a": ag.raw_segment_claims(a)})["a"]), 1)

    def test_scope_separates_reused_ranges(self):
        a = host(1, "192.168.1.10", "192.168.1.1", [], site="A")
        b = host(2, "192.168.1.11", "192.168.1.1", [], site="B")
        res = ag.resolve_segments({"a": ag.raw_segment_claims(a), "b": ag.raw_segment_claims(b)})
        self.assertNotEqual(res["a"][0][0], res["b"][0][0])

    def test_placeholder_unplaced(self):
        a = host(1, "10.0.1.10", "10.0.1.1", [], vmNetwork={"state": "STOPPED", "subnet": "DEALLOCATED"})
        self.assertIsNone(ag.raw_segment_claims(a))


class Sensitivity(Base):
    def test_runs_and_restores_config(self):
        assets = [host(1, "10.0.1.10", "10.0.1.1", [det("1")], external=True),
                  host(2, "10.0.1.11", "10.0.1.1", [det("2", port=445)], acs=5)]
        before = dict(vars(ag.C))
        with redirect_stdout(io.StringIO()):
            ag.run_sensitivity(assets)
        self.assertEqual(before, dict(vars(ag.C)))


if __name__ == "__main__":
    unittest.main()