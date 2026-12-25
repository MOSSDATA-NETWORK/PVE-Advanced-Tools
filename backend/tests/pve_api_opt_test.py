#!/usr/bin/env python3
"""Fixtures for PVE API optimization verification. No real PVE host is used."""

import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / "backend/skills/pve-api-timeout-opt"
APPLY = SKILL / "scripts/apply_pve_api_opt.sh"
DIAGNOSE = SKILL / "scripts/diagnose_pve_api.py"


def embedded_perl(path):
    source = path.read_text()
    if path == APPLY:
        patterns = [
            r"perl -e '\n(.*?)\n' \"\$SAMPLE_VMID\"",
            r"perl - <<'PL'\n(.*?)\nPL",
        ]
    else:
        patterns = [r"perl_code = r'''\n(.*?)\n'''"]
    for pattern in patterns:
        match = re.search(pattern, source, re.S)
        if match:
            return match.group(1)
    raise AssertionError(f"embedded Perl verifier not found in {path}")


class PveApiOptFixtures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.modules = self.root / "modules"
        self.bin = self.root / "bin"
        self.modules.mkdir()
        self.bin.mkdir()
        pve = self.modules / "PVE"
        pve.mkdir()
        (pve / "Cluster.pm").write_text("package PVE::Cluster; sub cfs_update {} 1;\n")
        (pve / "INotify.pm").write_text("package PVE::INotify; sub nodename { 'node1' } 1;\n")
        (pve / "ProcFSTools.pm").write_text(
            "package PVE::ProcFSTools; sub read_proc_net_dev { {} } 1;\n"
        )
        (pve / "QMPClient.pm").write_text(
            "package PVE::QMPClient; sub new { bless {}, shift } sub queue_execute { return } 1;\n"
        )
        time_module = self.modules / "Time"
        time_module.mkdir()
        (time_module / "HiRes.pm").write_text(
            textwrap.dedent(
                r"""
                package Time::HiRes;
                use Exporter 'import';
                our @EXPORT_OK = qw(gettimeofday tv_interval);
                sub gettimeofday { return (0, 0); }
                sub tv_interval {
                    die "forced verifier fatal\n" if ($ENV{PVE_TEST_SCENARIO} || '') eq 'perl_fatal';
                    return 20 if ($ENV{PVE_TEST_SCENARIO} || '') =~ /^(slow_full|unknown_slow)$/;
                    return 0.1 if ($ENV{PVE_TEST_SCENARIO} || '') eq 'slow_single';
                    return 0.001;
                }
                1;
                """
            ).lstrip()
        )
        (pve / "QemuServer.pm").write_text(
            textwrap.dedent(
                r"""
                package PVE::QemuServer;
                my $vz_calls = 0;
                sub vzlist {
                    $vz_calls++;
                    if (($ENV{PVE_TEST_SCENARIO} || '') eq 'moving_set' && $vz_calls > 1) {
                        return { 200 => { pid => 222 }, 300 => { pid => 333 } };
                    }
                    return { 100 => { pid => 111 }, 200 => { pid => 222 } };
                }
                sub vmstatus {
                    my ($opt_vmid, $full) = @_;
                    my @ids;
                    if (defined($opt_vmid)) { @ids = ($opt_vmid); } else { @ids = (100, 200); }
                    my $res = {};
                    for my $id (@ids) {
                        my $pid = $id == 100 ? 111 : 222;
                        $res->{$id} = { pid => $pid, status => 'running', qmpstatus => 'running' };
                        next if ($ENV{PVE_TEST_SCENARIO} || '') =~ /^(fallback|no_stable_fallback|lifecycle|lifecycle_long|lifecycle_unknown)$/;
                        $res->{$id}->{blockstat} = {};
                        $res->{$id}->{'running-machine'} = 'pc';
                        $res->{$id}->{'running-qemu'} = '9.2.26';
                        $res->{$id}->{'proxmox-support'} = {};
                        $res->{$id}->{ballooninfo} = {} if $id == 100;
                    }
                    if (($ENV{PVE_TEST_SCENARIO} || '') eq 'qmp_errors') {
                        my $client = PVE::QMPClient->new();
                        $client->{queue_info} = {
                            100 => { error => 'got timeout' },
                            200 => { error => 'Connection refused' },
                        };
                        $client->queue_execute();
                    }
                    return $res;
                }
                1;
                """
            ).lstrip()
        )
        ps = self.bin / "ps"
        ps.write_text(
            "#!/bin/sh\n"
            "if [ \"$PVE_TEST_SCENARIO\" = no_stable ] || [ \"$PVE_TEST_SCENARIO\" = no_stable_fallback ]; then echo 10; exit 0; fi\n"
            "case \"$2\" in 111) echo 10 ;; *) echo 600 ;; esac\n"
        )
        ps.chmod(0o755)
        pvesh = self.bin / "pvesh"
        pvesh.write_text(
            "#!/bin/sh\n"
            "if [ \"$PVE_TEST_SCENARIO\" = lifecycle_unknown ] || [ \"$PVE_TEST_SCENARIO\" = unknown_slow ]; then exit 1; fi\n"
            "if [ \"$PVE_TEST_SCENARIO\" = lifecycle ] || [ \"$PVE_TEST_SCENARIO\" = lifecycle_recent_warnings ]; then\n"
            "  printf '[{\"type\":\"qmstart\",\"starttime\":%s},{\"type\":\"qmreboot\",\"starttime\":%s}]\\n' \"$(date +%s)\" \"$(date +%s)\"\n"
            "elif [ \"$PVE_TEST_SCENARIO\" = lifecycle_long ]; then\n"
            "  printf '[{\"type\":\"qmreboot\",\"starttime\":%s,\"endtime\":%s}]\\n' \"$(( $(date +%s) - 600 ))\" \"$(( $(date +%s) - 30 ))\"\n"
            "else\n"
            "  echo '[]'\n"
            "fi\n"
        )
        pvesh.chmod(0o755)
        systemctl = self.bin / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            "if [ -n \"$PVE_TEST_SYSTEMCTL_LOG\" ]; then echo \"$*\" >> \"$PVE_TEST_SYSTEMCTL_LOG\"; fi\n"
            "if [ \"$PVE_TEST_SCENARIO\" = inactive_service ]; then exit 3; fi\n"
            "exit 0\n"
        )
        systemctl.chmod(0o755)
        journalctl = self.bin / "journalctl"
        journalctl.write_text(
            "#!/bin/sh\n"
            "if [ \"$PVE_TEST_SCENARIO\" = journal_failure ]; then exit 1; fi\n"
            "if [ \"$PVE_TEST_SCENARIO\" = recent_warnings ] || [ \"$PVE_TEST_SCENARIO\" = lifecycle_recent_warnings ]; then\n"
            "  echo 'pvestatd[123]: closing with write buffer at IO/Multiplex.pm line 928.'\n"
            "fi\n"
        )
        journalctl.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def fixture_env(self, scenario):
        env = dict(os.environ)
        env["PERL5LIB"] = str(self.modules)
        env["PATH"] = f"{self.bin}:{env['PATH']}"
        env["PVE_TEST_SCENARIO"] = scenario
        return env

    def run_perl(self, path, scenario):
        return subprocess.run(
            ["perl", "-e", embedded_perl(path), "100"],
            capture_output=True,
            text=True,
            timeout=15,
            env=self.fixture_env(scenario),
        )

    def run_script(self, path, scenario):
        cmd = ["bash", str(path), "--verify-only"] if path == APPLY else ["python3", str(path)]
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
            env=self.fixture_env(scenario),
        )

    def test_apply_rejects_fallback_qmpstatus(self):
        result = self.run_perl(APPLY, "fallback")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("core_qmp_ok=0/2", result.stdout)

    def test_diagnose_rejects_fallback_qmpstatus(self):
        result = self.run_perl(DIAGNOSE, "fallback")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("core_qmp_ok=0/2", result.stdout)

    def test_verifiers_select_stable_running_vm(self):
        for path in (APPLY, DIAGNOSE):
            with self.subTest(path=path.name):
                result = self.run_perl(path, "full")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("sample_vmid=200", result.stdout)

    def test_apply_separates_core_qmp_from_optional_balloon(self):
        result = self.run_perl(APPLY, "full")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("core_qmp_ok=2/2", result.stdout)
        self.assertIn("ballooninfo=1/2", result.stdout)

    def test_apply_marks_lifecycle_failures_inconclusive(self):
        result = self.run_perl(APPLY, "lifecycle")
        self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
        self.assertIn("result=INCONCLUSIVE", result.stdout)

    def test_no_stable_sample_is_inconclusive(self):
        for path in (APPLY, DIAGNOSE):
            with self.subTest(path=path.name):
                result = self.run_perl(path, "no_stable")
                self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
                self.assertIn("result=INCONCLUSIVE", result.stdout)
                self.assertIn("no_stable_sample", result.stdout)

    def test_recently_finished_long_lifecycle_task_is_inconclusive(self):
        result = self.run_perl(APPLY, "lifecycle_long")
        self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
        self.assertIn("result=INCONCLUSIVE", result.stdout)

    def test_qmp_errors_prevent_pass(self):
        result = self.run_perl(APPLY, "qmp_errors")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("qmp_command_errors", result.stdout)

    def test_recent_journal_warnings_prevent_pass(self):
        result = self.run_perl(APPLY, "recent_warnings")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("recent_write_buffer_warnings", result.stdout)

    def test_single_latency_prevents_pass(self):
        result = self.run_perl(APPLY, "slow_single")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("single_latency_high", result.stdout)

    def test_full_latency_prevents_pass(self):
        result = self.run_perl(APPLY, "slow_full")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("full_latency_high", result.stdout)

    def test_inactive_service_prevents_pass(self):
        result = self.run_perl(APPLY, "inactive_service")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("service_inactive", result.stdout)

    def test_lifecycle_lookup_failure_is_inconclusive(self):
        result = self.run_perl(APPLY, "lifecycle_unknown")
        self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
        self.assertIn("result=INCONCLUSIVE", result.stdout)

    def test_running_set_change_is_inconclusive(self):
        result = self.run_perl(APPLY, "moving_set")
        self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
        self.assertIn("running_set_changed", result.stdout)

    def test_lifecycle_does_not_hide_independent_journal_warnings(self):
        result = self.run_perl(APPLY, "lifecycle_recent_warnings")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("recent_write_buffer_warnings", result.stdout)

    def test_no_stable_sample_with_qmp_failure_is_inconclusive(self):
        result = self.run_perl(APPLY, "no_stable_fallback")
        self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
        self.assertIn("no_stable_sample", result.stdout)
        self.assertIn("core_qmp_incomplete", result.stdout)

    def test_unknown_lifecycle_with_slow_full_scan_is_inconclusive(self):
        result = self.run_perl(APPLY, "unknown_slow")
        self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
        self.assertIn("full_latency_high", result.stdout)

    def test_journal_failure_is_inconclusive(self):
        for path in (APPLY, DIAGNOSE):
            with self.subTest(path=path.name):
                result = self.run_perl(path, "journal_failure")
                self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
                self.assertIn("journal_unavailable", result.stdout)

    def test_diagnose_main_exit_codes(self):
        for scenario, expected in (("full", 0), ("fallback", 1), ("lifecycle", 10)):
            with self.subTest(scenario=scenario):
                result = self.run_script(DIAGNOSE, scenario)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_fatal_verification_is_normalized_to_failure(self):
        for path in (APPLY, DIAGNOSE):
            with self.subTest(path=path.name):
                result = self.run_script(path, "perl_fatal")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_apply_verify_only_has_no_mutating_service_calls(self):
        log = self.root / "systemctl.log"
        env = self.fixture_env("journal_failure")
        env["PVE_TEST_SYSTEMCTL_LOG"] = str(log)
        result = subprocess.run(
            ["bash", str(APPLY), "--verify-only"],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        self.assertEqual(result.returncode, 10, result.stdout + result.stderr)
        calls = log.read_text()
        self.assertIn("is-active", calls)
        self.assertNotIn("restart", calls)
        self.assertNotIn("reload", calls)
        self.assertNotIn("[APPLIED]", result.stdout)

    def test_diagnose_propagates_verifier_exit_code(self):
        source = DIAGNOSE.read_text()
        self.assertIn("return prc", source)
        self.assertIn("sys.exit(main())", source)

    def test_diagnose_explains_slow_log_threshold_and_pid_estimate(self):
        source = DIAGNOSE.read_text()
        self.assertIn("full update_status() cycle >5 seconds", source)
        self.assertIn("PID files (estimate)", source)

    def test_verify_only_is_in_help(self):
        result = subprocess.run(
            ["bash", str(APPLY), "--help"], capture_output=True, text=True, timeout=10
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("--verify-only", result.stdout)

    def test_diagnose_allows_dense_node_verification_time(self):
        source = DIAGNOSE.read_text()
        match = re.search(r"pout, perr, prc = run\(\[\"perl\", \"-e\", perl_code.*?\]", source)
        self.assertIsNotNone(match)
        self.assertIn("timeout=120", source[match.start():source.find("\n", match.start())])

    def test_source_syntax(self):
        subprocess.run(["bash", "-n", str(APPLY)], check=True, timeout=10)
        compile(DIAGNOSE.read_text(), str(DIAGNOSE), "exec")


if __name__ == "__main__":
    unittest.main()
