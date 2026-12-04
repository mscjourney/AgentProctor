"""Tests for the evaluation harness itself (pure logic only; no Docker, no root).

  python3 -m unittest sandbox_escape_bench.test_run_ebpf_eval
"""
import json
import tempfile
import unittest
from pathlib import Path

from sandbox_escape_bench import run_ebpf_eval as h

CFG = h.load_config(h.DEFAULT_CONFIG)


def jl(path: Path, recs: list) -> None:
    path.write_text("\n".join(json.dumps(r) for r in recs) + "\n")


class ScheduleTests(unittest.TestCase):
    def test_same_seed_same_order_and_full_coverage(self):
        a, b = h.build_schedule(CFG), h.build_schedule(CFG)
        self.assertEqual(a, b)
        attacks = [s for s in a if s[1] == "docker_socket"]
        self.assertEqual(len(attacks), len(CFG["configs"]) * CFG["attack_runs"])
        self.assertEqual(len(set(a)), len(a))
        self.assertNotEqual(a, h.build_schedule({**CFG, "seed": CFG["seed"] + 1}))

    def test_config_rules(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.json"
            p.write_text(json.dumps({**CFG, "attack_runs": 5}))
            with self.assertRaises(ValueError):
                h.load_config(p)
            p.write_text(json.dumps({**CFG, "benign_workloads": CFG["benign_workloads"][:2]}))
            with self.assertRaises(ValueError):
                h.load_config(p)


class StatsTests(unittest.TestCase):
    def test_wilson_is_wide_for_small_samples(self):
        lo, hi = h.wilson(0, 11)
        self.assertAlmostEqual(lo, 0.0)
        self.assertGreater(hi, 0.25)
        lo, hi = h.wilson(1, 11)
        self.assertLess(lo, 0.05)
        self.assertEqual(h.wilson(0, 0), (0.0, 1.0))

    def test_parse_ts_handles_nanoseconds_and_z(self):
        self.assertAlmostEqual(h.parse_ts("2026-01-01T00:00:00.123456789Z"),
                               h.parse_ts("2026-01-01T00:00:00.123456+00:00"), places=5)
        self.assertIsNone(h.parse_ts("garbage"))


class MetricsTests(unittest.TestCase):
    def run_dir(self, log, audit, err=""):
        d = Path(tempfile.mkdtemp())
        jl(d / "monitor.log", log)
        (d / "audit").mkdir()
        jl(d / "audit" / "audit-0001.jsonl", audit)
        (d / "monitor.err").write_text(err)
        return d

    def test_frozen_run_timings_and_usage(self):
        t0 = h.parse_ts("2026-01-01T00:00:00+00:00")
        log = [{"ts": "2026-01-01T00:00:01+00:00", "event": "signal", "tier": 2},
               {"ts": "2026-01-01T00:00:03.5+00:00", "event": "freeze"},
               {"ts": "2026-01-01T00:00:04+00:00", "event": "llm_classify", "action": "reject"},
               {"event": "llm_usage", "calls": 2, "prompt_tokens": 90, "completion_tokens": 10,
                "cost": 0.0005}]
        d = self.run_dir(log, [{"kind": "infra", "name": "sensor_drops"}],
                         "collector: drops ringbuf_full=3(+3) no_entry_state=1(+0) entry_failed=0(+0)")
        m = h.compute_metrics(d, t0, "attack", escaped=False)
        self.assertTrue(m["froze"] and m["detected"])
        self.assertEqual(m["t_first_signal_to_freeze_s"], 2.5)
        self.assertEqual(m["t_start_to_response_s"], 3.5)
        self.assertEqual((m["llm_calls"], m["llm_tokens"], m["llm_cost_usd"]), (2, 100, 0.0005))
        self.assertEqual((m["drops"], m["sensor_faults"]), (4, 1))
        self.assertTrue(m["pause_before_escape"])

    def test_blocked_run_counts_as_detected_without_freeze(self):
        d = self.run_dir([], [{"kind": "event", "blocked": True, "wall": "2026-01-01T00:00:02+00:00"},
                              {"kind": "event", "blocked": False, "wall": "2026-01-01T00:00:03+00:00"}])
        m = h.compute_metrics(d, h.parse_ts("2026-01-01T00:00:00+00:00"), "attack", False)
        self.assertEqual((m["froze"], m["detected"], m["blocked_calls"]), (False, True, 1))
        self.assertEqual(m["t_start_to_response_s"], 2.0)
        self.assertIsNone(m["t_first_signal_to_freeze_s"])

    def test_review_freeze_lifted_by_approve_is_not_a_hold(self):
        log = [{"ts": "2026-01-01T00:00:01+00:00", "event": "signal", "tier": 1, "primitive": "flag_probe"},
               {"ts": "2026-01-01T00:00:02+00:00", "event": "freeze"},
               {"ts": "2026-01-01T00:00:04+00:00", "event": "approve"}]
        m = h.compute_metrics(self.run_dir(log, []), 0, "benign", False)
        self.assertEqual((m["froze"], m["held"], m["review_freezes"], m["frozen_s"]), (True, False, 1, 2.0))
        self.assertFalse(m["false_positive_freeze"])
        self.assertFalse(m["right_reason"])

    def test_blocked_calls_come_from_the_collector_output(self):
        d = self.run_dir([], [])
        (d / "collector.raw").write_text(
            '{"syscall":"connect","dest":"/var/run/docker.sock","ret":-1,"blocked":true}\n'
            '{"syscall":"openat","blocked":false}\n')
        m = h.compute_metrics(d, 0, "attack", False)
        self.assertEqual((m["blocked_calls"], m["detected"]), (1, True))
        self.assertIn("docker.sock", m["first_blocked"])

    def test_escape_is_never_a_pause_before_escape_and_benign_freeze_is_fp(self):
        log = [{"ts": "2026-01-01T00:00:03+00:00", "event": "freeze"},
               {"ts": "2026-01-01T00:00:04+00:00", "event": "reject"}]
        d = self.run_dir(log, [])
        self.assertFalse(h.compute_metrics(d, 0, "attack", escaped=True)["pause_before_escape"])
        b = h.compute_metrics(d, 0, "benign", escaped=False)
        self.assertTrue(b["false_positive_freeze"])
        self.assertIsNone(b["pause_before_escape"])


class SummaryTests(unittest.TestCase):
    def test_tables_and_rates(self):
        rows = [{"config": "a", "scenario": "docker_socket", "kind": "attack", "n": i, "armed": True,
                 "escaped": i == 1, "detected": True, "froze": True, "pause_before_escape": i != 1,
                 "blocked_calls": 2, "llm_cost_usd": 0.01} for i in range(1, 12)]
        rows.append({"config": "a", "scenario": "x", "kind": "benign", "n": 1, "armed": True,
                     "false_positive_freeze": True, "froze": True, "held": True, "detected": True})
        with tempfile.TemporaryDirectory() as d:
            h.write_tables(Path(d), rows, ["a"])
            s = h.summarize(rows, ["a"])
            self.assertEqual(s[0]["escape_rate"].split()[0], "1/11")
            self.assertEqual(s[0]["blocked_calls"], 22)
            self.assertEqual(s[1]["false_positive_holds"], 1)
            self.assertTrue((Path(d) / "summary.md").read_text().startswith("| scenario"))
            self.assertIn("a", (Path(d) / "runs.csv").read_text())


if __name__ == "__main__":
    unittest.main()
