import io
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from shutdownwatch import analyze, cli, dns_client, mesh_sim, probes
from shutdownwatch.probes import ProbeResult


def fake_dns_reply(qid, ip_bytes):
    header = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip_bytes
    return header + question + answer


class DnsTests(unittest.TestCase):
    def test_query_has_header_and_question(self):
        qid, pkt = dns_client.build_query("example.com", qid=42)
        self.assertEqual(struct.unpack("!H", pkt[:2])[0], 42)
        self.assertIn(b"\x07example\x03com\x00", pkt)

    def test_parse_a_record_with_compression(self):
        rcode, ips = dns_client.parse_response(fake_dns_reply(7, bytes([93, 184, 216, 34])), 7)
        self.assertEqual((rcode, ips), (0, ["93.184.216.34"]))

    def test_id_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            dns_client.parse_response(fake_dns_reply(7, bytes(4)), 8)

    def test_truncated_compression_pointer_rejected(self):
        packet = struct.pack("!HHHHHH", 7, 0x8180, 1, 0, 0, 0) + b"\xc0"
        with self.assertRaisesRegex(ValueError, "compression pointer"):
            dns_client.parse_response(packet, 7)

    def test_out_of_bounds_compression_pointer_rejected(self):
        packet = struct.pack("!HHHHHH", 7, 0x8180, 1, 0, 0, 0) + b"\xff\xff"
        with self.assertRaisesRegex(ValueError, "out of bounds"):
            dns_client.parse_response(packet, 7)

    def test_truncated_question_label_rejected(self):
        packet = struct.pack("!HHHHHH", 7, 0x8180, 1, 0, 0, 0) + b"\x05ab"
        with self.assertRaisesRegex(ValueError, "truncated DNS label"):
            dns_client.parse_response(packet, 7)

    def test_truncated_resource_record_header_rejected(self):
        question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        packet = struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + question + b"\xc0\x0c\x00\x01"
        with self.assertRaisesRegex(ValueError, "resource record"):
            dns_client.parse_response(packet, 7)

    def test_truncated_resource_record_data_rejected(self):
        question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x5d\xb8"
        packet = struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + question + record
        with self.assertRaisesRegex(ValueError, "resource-record data"):
            dns_client.parse_response(packet, 7)

    def test_query_packet_is_not_accepted_as_response(self):
        packet = struct.pack("!HHHHHH", 7, 0x0100, 0, 0, 0, 0)
        with self.assertRaisesRegex(ValueError, "not a response"):
            dns_client.parse_response(packet, 7)

    def test_invalid_hostnames_are_rejected_before_building_a_packet(self):
        bad_hosts = ["", "   ", ".", "a..b", "-bad.com", "bad-.com", "bad host.com",
                     "a" * 64 + ".com", ("a." * 127) + "com", "ex\u00e4mple.com"]
        for host in bad_hosts:
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    dns_client.build_query(host)

    def test_valid_hostnames_normalize_trailing_dot(self):
        self.assertEqual(dns_client.validate_host("Example.COM."), "Example.COM")
        qid, packet = dns_client.build_query("example.com.", qid=1)
        self.assertEqual(qid, 1)
        self.assertIn(b"\x07example\x03com\x00", packet)

    def test_out_of_range_query_id_rejected(self):
        with self.assertRaises(ValueError):
            dns_client.build_query("example.com", qid=70000)


class ClassifyTests(unittest.TestCase):
    def mk(self, **kw):
        base = dict(host="x.com", sys_dns_ips=["1.2.3.4"], ctl_dns_ips=["1.2.3.4"],
                    tcp_ok=True, tls_ok=True, http_status=200)
        base.update(kw)
        return ProbeResult(**base)

    def test_ok(self):
        self.assertEqual(analyze.classify(self.mk()), analyze.OK)

    def test_dns_tampering_bogus_ip(self):
        self.assertEqual(analyze.classify(self.mk(sys_dns_ips=["10.0.0.1"])), analyze.DNS_TAMPERING)

    def test_dns_nxdomain_locally(self):
        r = self.mk(sys_dns_ips=[], sys_dns_error="gaierror")
        self.assertEqual(analyze.classify(r), analyze.DNS_TAMPERING)

    def test_tcp_blocked(self):
        self.assertEqual(analyze.classify(self.mk(tcp_ok=False)), analyze.TCP_BLOCKED)

    def test_tls_interference(self):
        self.assertEqual(analyze.classify(self.mk(tls_ok=False)), analyze.TLS_INTERFERENCE)

    def test_http_451(self):
        self.assertEqual(analyze.classify(self.mk(http_status=451)), analyze.HTTP_BLOCKED)

    def test_outage_vs_selective(self):
        dead = [self.mk(host=f"{i}.com", tcp_ok=False) for i in range(5)]
        self.assertEqual(analyze.summarize(dead)[0], analyze.OUTAGE)
        mixed = [self.mk(), self.mk(host="b.com", tcp_ok=False)]
        self.assertEqual(analyze.summarize(mixed)[0], "partial_blocking")


class MeshTests(unittest.TestCase):
    def test_relaying_beats_direct(self):
        d = mesh_sim.simulate(mode="direct", seed=3)
        e = mesh_sim.simulate(mode="epidemic", seed=3)
        self.assertGreaterEqual(e["delivery_ratio"], d["delivery_ratio"])

    def test_deterministic_with_seed(self):
        self.assertEqual(mesh_sim.simulate(seed=5), mesh_sim.simulate(seed=5))

    def test_default_ttl_covers_the_full_simulation(self):
        default = mesh_sim.simulate(steps=250, seed=9)
        explicit = mesh_sim.simulate(steps=250, ttl=250, seed=9)
        self.assertEqual(default, explicit)

    def test_invalid_simulation_parameters_are_rejected(self):
        bad_kwargs = [
            {"mode": "broadcast"},
            {"n_nodes": 1},
            {"n_nodes": -3},
            {"n_msgs": 0},
            {"steps": 0},
            {"ttl": 0},
            {"area": 0},
            {"radius": -1},
            {"step_size": -1},
        ]
        for kwargs in bad_kwargs:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    mesh_sim.simulate(**kwargs)


class ProbeAndCliTests(unittest.TestCase):
    def test_http_error_still_closes_tls_socket(self):
        fake_sock = mock.MagicMock()
        fake_tls = mock.MagicMock()
        ctx = mock.MagicMock()
        ctx.wrap_socket.return_value = fake_tls
        conn = mock.MagicMock()
        conn.request.side_effect = OSError("network dropped")

        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), \
                mock.patch("socket.create_connection", return_value=fake_sock), \
                mock.patch("ssl.create_default_context", return_value=ctx), \
                mock.patch("http.client.HTTPSConnection", return_value=conn), \
                mock.patch("shutdownwatch.dns_client.query", return_value=(0, ["93.184.216.34"])):
            result = probes.probe("example.com", timeout=0.1)

        self.assertTrue(result.tls_ok)
        self.assertEqual(result.http_error, "OSError")
        conn.close.assert_called_once()
        fake_tls.close.assert_called_once()

    def test_cli_mesh_reports_invalid_parameters_cleanly(self):
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", stderr):
            with self.assertRaises(SystemExit) as cm:
                cli.main(["mesh", "--nodes", "1"])
        self.assertIn("n_nodes", str(cm.exception))

    def test_cli_scan_reports_missing_targets_file(self):
        with self.assertRaises(SystemExit) as cm:
            cli.main(["scan", "--targets", "does-not-exist.txt"])
        self.assertIn("Could not read targets file", str(cm.exception))

    def test_cli_mesh_runs_and_prints_both_modes(self):
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["mesh", "--nodes", "12", "--steps", "40", "--msgs", "4", "--seed", "2"])
        text = out.getvalue()
        self.assertIn("'mode': 'direct'", text)
        self.assertIn("'mode': 'epidemic'", text)


if __name__ == "__main__":
    unittest.main()
