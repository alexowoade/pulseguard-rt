"""Host-side checks: run with `make check` (no QNX target needed)."""
import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "cockpit"))


class TelemetryLayout(unittest.TestCase):
    def test_cockpit_struct_matches_c_header(self):
        """The cockpit's struct format must match pg_telemetry_pkt_t byte for byte."""
        src = os.path.join(ROOT, "build", "telem_size.c")
        exe = os.path.join(ROOT, "build", "telem_size")
        with open(src, "w") as f:
            f.write('#include <stdio.h>\n#include <stddef.h>\n#include "pulseguard_proto.h"\n'
                    'int main(void){printf("%zu %zu %zu\\n", sizeof(pg_telemetry_pkt_t),'
                    ' offsetof(pg_telemetry_pkt_t, angle_rad), offsetof(pg_telemetry_pkt_t, jit_hist));return 0;}\n')
        subprocess.check_call(["gcc", "-std=c11", "-I" + os.path.join(ROOT, "include"), src, "-o", exe])
        size, off_angle, off_hist = map(int, subprocess.check_output([exe]).split())
        import server
        self.assertEqual(server.PKT.size, size)
        self.assertEqual(off_angle, 72)     # 8+16+8*4+4*4
        self.assertEqual(off_hist, 156)


class TraceParser(unittest.TestCase):
    def test_printable_d0_rendered_as_string(self):
        import parse_causal_trace as p
        lines = [
            't:0xaa7e2dc165 CPU:01 USREVENT        :EVENT:100          STR:"" ", d0:0x00002022 d1:0x00000000',
            't:0xace0581428 CPU:01 USREVENT        :EVENT:116          STR:"k2", d0:0x0000326b d1:0x00000001',
            't:0xafe9b82ec49 CPU:01 USREVENT        :EVENT:104         , d0:0x0055d015 d1:0x00000001',
        ]
        got = [p.RE_USR.search(l).groups() for l in lines]
        self.assertEqual([int(g[2]) for g in got], [100, 116, 104])
        self.assertEqual(int(got[1][3], 16), 0x326B)


class Dataset(unittest.TestCase):
    def test_generator_uses_shared_headers_and_is_deterministic(self):
        exe = os.path.join(ROOT, "build", "gen_dataset")
        a = subprocess.check_output([exe, "1", "1"]).decode()
        b = subprocess.check_output([exe, "1", "1"]).decode()
        self.assertEqual(a, b)
        rows = a.strip().splitlines()[1:]
        kinds = {r.split(",")[2] for r in rows}
        self.assertEqual(kinds, {"nominal", "emi", "wear", "drift"})


class RecordedEvidence(unittest.TestCase):
    def test_recorded_bundle_passes_and_hashes_match(self):
        v = os.path.join(ROOT, "verification")
        with open(os.path.join(v, "summary.json")) as f:
            summary = json.load(f)
        self.assertTrue(summary["all_pass"], [c["id"] for c in summary["checks"] if not c["pass"]])
        subprocess.check_call(["sha256sum", "--quiet", "-c", "SHA256SUMS.txt"], cwd=v)

    def test_readme_numbers_come_from_summary(self):
        with open(os.path.join(ROOT, "README.md")) as f:
            readme = f.read()
        self.assertNotIn("68.5", readme, "old, unfair headline number is back")
        self.assertIn("<!-- generated:results -->", readme)


if __name__ == "__main__":
    unittest.main()
