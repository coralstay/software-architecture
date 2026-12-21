# ---
# title: tests/test_concurrency_and_signals.py
# description: scripts/*.sh 동시성·TOCTOU 레이스(CWE-367) 및 결함 주입·시그널·CWE-59 크로스셸 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 1,892줄 단일 고급 테스트 모듈을 응집도 높은 모듈로 분해해 동시 8프로세스 reset.sh 경합(CWE-367),
#   라이브 TOCTOU 심링크 스왑, bash/zsh SIGTERM 임시 디렉토리 누수·고아 프로세스, FIFO 블로킹,
#   재귀 reset.sh mv 실패 시 POSIX set -e 오류 전파 및 bash/zsh 무누수, chmod 000 무누수, pipefail 기반 SIGPIPE 출력 검증,
#   CWE-59 조상 심링크·../·CDPATH 미끼 탈출 차단을 독립 검증한다.
#   참고: 『리팩터링 2판』 Ch.6(Extract Module), 『데이터 중심 어플리케이션 설계』 Ch.7–8,
#   『소프트웨어 아키텍처 The Hard Parts』, 『Efficient Linux at the Command Line』,
#   『실용주의 프로그래머』 Ch.8, 『유닛 테스팅 단위 테스트』 Ch.4, 『레거시코드활용전략』, ISTQB CTFL v4.0.1 §4.3,
#   POSIX.1-2024 `set -e` (errexit)·trap·cd(1) CDPATH·pipefail 규격 (https://pubs.opengroup.org/onlinepubs/9799919799/),
#   NIST SP 800-218 SSDF RV.1 (https://csrc.nist.gov/pubs/sp/800/218/final),
#   ISO/IEC 25010:2023 Security/Maintainability, MITRE CWE-59/CWE-367.
# [동작] 준비: 격리 임시 작업공간·TMPDIR·0444 스켈레톤·chmod 000 하위 폴더·mv 실패 스텁·CDPATH 미끼·외부 센티넬·FIFO 생성 →
#   실행: Barrier 동기화 8스레드 병렬 실행, TOCTOU 스왑 스레드, bash/zsh SIGTERM·mv 실패·chmod 000·CDPATH·pipefail·CWE-59 벡터 실행 →
#   단언: 동시 8프로세스 100% 성공, 외부 파일 무훼손, 재귀 mv 실패·chmod 000 시 bash/zsh 전수 거짓 성공 차단 및 .reset.*/TMPDIR 누수 0건, CDPATH 우회 차단 검증
# [확인] python3 -B -m unittest, /usr/bin/python3 -B -m unittest, pytest, arch-fitness.py --strict, source-header lint --strict ., ruff check 통과
# [한계] 시그널 테스트는 시스템에 설치된 /bin/bash·/bin/zsh(/opt/homebrew/bin/bash)을 대상으로 실행한다.
"""Concurrency, TOCTOU race, fault-injection, signal-safety, and cross-shell CWE-59 tests."""

from __future__ import annotations

import concurrent.futures
import contextlib
import os
import signal
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

try:
    from tests._script_test_harness import (
        ExecutionContext,
        available_shells,
        build_isolated_env,
        execute_script,
        make_stub_executable,
        resolve_script,
    )
except ModuleNotFoundError:
    from _script_test_harness import (  # type: ignore[no-redef]
        ExecutionContext,
        available_shells,
        build_isolated_env,
        execute_script,
        make_stub_executable,
        resolve_script,
    )


class TestConcurrencyAndToctou(unittest.TestCase):
    """Advanced Test 1: Concurrency & TOCTOU Race Testing (CC-01, CC-02, CC-04)."""

    def test_concurrent_eight_processes_reset_sh_zero_failures(self) -> None:
        worker_count = 8
        rounds = 5
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "concurrent_kata"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            expected_payloads: dict[str, bytes] = {}
            for index in range(15):
                payload = f"# kata file {index}\nprint({index})\n".encode()
                skeleton_file = skeleton_dir / f"file_{index:02d}.py"
                skeleton_file.write_bytes(payload)
                skeleton_file.chmod(0o444)
                expected_payloads[skeleton_file.name] = payload

            context = ExecutionContext(workspace, temp_probe_dir)
            failures: list[str] = []
            for _ in range(rounds):
                self._corrupt_readonly_targets(kata_dir, expected_payloads)
                failures.extend(self._run_parallel_reset_wave(context, worker_count))

            self.assertEqual(failures, [], f"concurrent reset failures: {failures[:5]}")
            for file_name, expected_bytes in expected_payloads.items():
                restored = kata_dir / file_name
                self.assertEqual(restored.read_bytes(), expected_bytes)
                self.assertEqual(stat.S_IMODE(restored.stat().st_mode), 0o644)
            leftovers = [name for name in os.listdir(kata_dir) if name.startswith(".reset.")]
            self.assertEqual(leftovers, [])

    def _corrupt_readonly_targets(
        self, kata_dir: Path, expected_payloads: dict[str, bytes]
    ) -> None:
        for file_name in expected_payloads:
            target_file = kata_dir / file_name
            if target_file.exists():
                target_file.chmod(0o644)
            target_file.write_bytes(b"CORRUPTED")
            target_file.chmod(0o444)

    def _run_parallel_reset_wave(
        self, context: ExecutionContext, worker_count: int
    ) -> list[str]:
        barrier = threading.Barrier(worker_count)

        def invoke_reset(_worker_id: int) -> str | None:
            barrier.wait(timeout=5.0)
            result = execute_script(resolve_script("reset.sh"), ["concurrent_kata"], context)
            if result.returncode != 0:
                return f"rc={result.returncode}: {result.stderr.strip()}"
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            outcomes = list(pool.map(invoke_reset, range(worker_count)))
        return [error for error in outcomes if error is not None]

    def test_toctou_live_symlink_swap_never_clobbers_outside_victim(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            victim_file = workspace / "outside_victim.txt"
            victim_file.write_bytes(b"IMMUTABLE_VICTIM")
            victim_mode = stat.S_IMODE(victim_file.stat().st_mode)

            kata_dir = workspace / "practice" / "toctou_kata"
            (kata_dir / ".skeleton").mkdir(parents=True)
            (kata_dir / ".skeleton" / "main.py").write_bytes(b"CLEAN_BODY\n")
            target_file = kata_dir / "main.py"
            stop_event = threading.Event()
            context = ExecutionContext(workspace, temp_probe_dir)
            attacker = threading.Thread(
                target=self._swap_symlink_until_stopped,
                args=(target_file, victim_file, stop_event),
                daemon=True,
            )
            attacker.start()
            try:
                for _ in range(12):
                    execute_script(resolve_script("reset.sh"), [str(kata_dir)], context)
            finally:
                stop_event.set()
                attacker.join(timeout=2.0)

            final_run = execute_script(resolve_script("reset.sh"), [str(kata_dir)], context)
            self.assertEqual(final_run.returncode, 0, final_run.stderr)
            self.assertEqual(victim_file.read_bytes(), b"IMMUTABLE_VICTIM")
            self.assertEqual(stat.S_IMODE(victim_file.stat().st_mode), victim_mode)
            self.assertFalse(target_file.is_symlink())
            self.assertEqual(target_file.read_bytes(), b"CLEAN_BODY\n")

    def _swap_symlink_until_stopped(
        self, target_file: Path, victim_file: Path, stop_event: threading.Event
    ) -> None:
        while not stop_event.is_set():
            try:
                if target_file.exists() or target_file.is_symlink():
                    target_file.unlink()
                os.symlink(str(victim_file), target_file)
            except OSError:
                pass
            time.sleep(0.002)

    def test_concurrent_cpp_run_and_test_zero_temp_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "cpp_race"
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.cpp").write_text(
                '#include <cstdio>\nint main() { std::puts("RUN_OK"); return 0; }\n',
                encoding="utf-8",
            )
            (kata_dir / "test.cpp").write_text(
                '#include <cstdio>\nint main() { std::puts("TEST_OK"); return 0; }\n',
                encoding="utf-8",
            )
            context = ExecutionContext(workspace, temp_probe_dir)
            tasks = [("run.sh", "RUN_OK\n")] * 4 + [("test.sh", "TEST_OK\n")] * 4
            barrier = threading.Barrier(len(tasks))

            def worker(pair: tuple[str, str]) -> tuple[int, str, str]:
                script_name, expected = pair
                barrier.wait(timeout=5.0)
                result = execute_script(resolve_script(script_name), [str(kata_dir)], context)
                return result.returncode, result.stdout, expected

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as pool:
                outcomes = list(pool.map(worker, tasks))
            for returncode, stdout, expected in outcomes:
                self.assertEqual(returncode, 0)
                self.assertEqual(stdout, expected)
            self.assertEqual(os.listdir(temp_probe_dir), [])


class TestFaultInjectionAndSignalChaos(unittest.TestCase):
    """Advanced Test 2: Fault-Injection, Signal Chaos, and Cross-Shell CWE-59 Testing."""

    def test_sigterm_during_cpp_run_and_test_zero_leaks_and_orphans(self) -> None:
        sleeper_cpp = (
            "#include <cstdio>\n"
            "#include <unistd.h>\n"
            "int main() {\n"
            '  std::printf("READY:%d\\n", static_cast<int>(getpid()));\n'
            "  std::fflush(stdout);\n"
            "  for (int tick = 0; tick < 20; ++tick) { sleep(1); }\n"
            "  return 0;\n"
            "}\n"
        )
        for shell_binary in available_shells():
            for script_name, source_name in (("run.sh", "main.cpp"), ("test.sh", "test.cpp")):
                with self.subTest(shell=shell_binary, script=script_name):
                    self._assert_sigterm_reaps_child_and_temp_dir(
                        shell_binary, script_name, source_name, sleeper_cpp
                    )

    def _assert_sigterm_reaps_child_and_temp_dir(
        self,
        shell_binary: str,
        script_name: str,
        source_name: str,
        cpp_source: str,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "sigterm_cpp"
            kata_dir.mkdir(parents=True)
            (kata_dir / source_name).write_text(cpp_source, encoding="utf-8")
            context = ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
            with subprocess.Popen(
                [shell_binary, str(resolve_script(script_name)), str(kata_dir)],
                cwd=str(workspace),
                env=build_isolated_env(context),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as process:
                assert process.stdout is not None
                ready_line = process.stdout.readline().strip()
                self.assertTrue(ready_line.startswith("READY:"), f"unexpected line: {ready_line!r}")
                child_pid = int(ready_line.split(":", 1)[1])
                self.assertEqual(
                    len(os.listdir(temp_probe_dir)),
                    1,
                    "Negative control failed: TMPDIR was not used by mktemp -d",
                )
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=3.0)
            time.sleep(0.05)
            try:
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
            finally:
                self._reap_stray_pid(child_pid)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _reap_stray_pid(self, child_pid: int) -> None:
        with contextlib.suppress(ProcessLookupError):
            os.kill(child_pid, signal.SIGKILL)

    def test_reset_sh_blocks_skeleton_symlinks_and_readonly_dir_zero_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            root = Path(temp_root).resolve()
            workspace = root / "workspace"
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir(parents=True)
            secret_file = root / "outside_secret.txt"
            secret_file.write_text("TOP_SECRET", encoding="utf-8")
            outside_dir = root / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "leak.py").write_text("LEAKED", encoding="utf-8")
            context = ExecutionContext(workspace, temp_probe_dir)

            self._assert_symlink_escape_blocked(workspace, secret_file, outside_dir, context)
            self._assert_target_path_symlink_blocked(workspace, outside_dir, context)
            self._assert_readonly_and_unreadable_clean(workspace, temp_probe_dir)

    def test_reset_sh_cwe59_confinement_across_bash_and_zsh(self) -> None:  # ---- 1
        with tempfile.TemporaryDirectory() as temp_root:
            root = Path(temp_root).resolve()
            outside_one = root / "outside1" / "kata"
            outside_two = root / "outside2" / "kata"
            (outside_one / ".skeleton").mkdir(parents=True)
            (outside_two / ".skeleton").mkdir(parents=True)
            (outside_one / ".skeleton" / "victim.txt").write_text("OVERWRITTEN_1\n", encoding="utf-8")
            (outside_two / ".skeleton" / "victim.txt").write_text("OVERWRITTEN_2\n", encoding="utf-8")
            (outside_one / "victim.txt").write_text("SAFE_1\n", encoding="utf-8")
            (outside_two / "victim.txt").write_text("SAFE_2\n", encoding="utf-8")

            workspace = root / "workspace"
            temp_probe_dir = workspace / "tmp_probe"
            (workspace / "practice").mkdir(parents=True)
            temp_probe_dir.mkdir()
            os.symlink(str(root / "outside1"), workspace / "practice" / "escape_dir")

            vectors = (
                "practice/escape_dir/kata",
                f"{workspace}/practice/escape_dir/kata",
                "../outside2/kata",
            )
            for shell_binary in available_shells():
                context = ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
                for vector in vectors:
                    run = execute_script(resolve_script("reset.sh"), [vector], context)
                    self.assertEqual(run.returncode, 1, f"{shell_binary} bypassed {vector}")
            self.assertEqual((outside_one / "victim.txt").read_text(encoding="utf-8"), "SAFE_1\n")
            self.assertEqual((outside_two / "victim.txt").read_text(encoding="utf-8"), "SAFE_2\n")

    def _assert_target_path_symlink_blocked(
        self,
        workspace: Path,
        outside_dir: Path,
        context: ExecutionContext,
    ) -> None:
        (outside_dir / ".skeleton").mkdir(exist_ok=True)
        (outside_dir / ".skeleton" / "main.py").write_text("OVERWRITE\n", encoding="utf-8")
        (outside_dir / "main.py").write_text("EXTERNAL_ORIGINAL\n", encoding="utf-8")
        symlink_target = workspace / "practice" / "target_symlink"
        os.symlink(str(outside_dir), symlink_target)
        for target_argument in (
            str(symlink_target),
            f"{symlink_target}/",
            f"{symlink_target}/.",
            "target_symlink",
        ):
            run_result = execute_script(resolve_script("reset.sh"), [target_argument], context)
            self.assertEqual(
                run_result.returncode, 1, f"CWE-59 symlink target allowed: {target_argument}"
            )
        self.assertEqual((outside_dir / "main.py").read_text(encoding="utf-8"), "EXTERNAL_ORIGINAL\n")

    def _assert_symlink_escape_blocked(
        self,
        workspace: Path,
        secret_file: Path,
        outside_dir: Path,
        context: ExecutionContext,
    ) -> None:
        source_symlink_kata = workspace / "practice" / "src_symlink"
        (source_symlink_kata / ".skeleton").mkdir(parents=True)
        os.symlink(str(secret_file), source_symlink_kata / ".skeleton" / "main.py")
        source_symlink_run = execute_script(resolve_script("reset.sh"), [str(source_symlink_kata)], context)
        self.assertNotEqual(source_symlink_run.returncode, 0)
        self.assertFalse((source_symlink_kata / "main.py").exists())

        directory_symlink_kata = workspace / "practice" / "dir_symlink"
        directory_symlink_kata.mkdir(parents=True)
        os.symlink(str(outside_dir), directory_symlink_kata / ".skeleton")
        directory_symlink_run = execute_script(
            resolve_script("reset.sh"), [str(directory_symlink_kata)], context
        )
        self.assertNotEqual(directory_symlink_run.returncode, 0)
        self.assertFalse((directory_symlink_kata / "leak.py").exists())

        destination_symlink_kata = workspace / "practice" / "dest_dir_symlink"
        (destination_symlink_kata / ".skeleton").mkdir(parents=True)
        (destination_symlink_kata / ".skeleton" / "main.py").write_text("SAFE\n", encoding="utf-8")
        empty_outside = workspace / "empty_outside_dir"
        empty_outside.mkdir()
        os.symlink(str(empty_outside), destination_symlink_kata / "main.py")
        destination_symlink_run = execute_script(
            resolve_script("reset.sh"), [str(destination_symlink_kata)], context
        )
        self.assertEqual(destination_symlink_run.returncode, 0, destination_symlink_run.stderr)
        self.assertEqual(os.listdir(empty_outside), [])
        self.assertFalse((destination_symlink_kata / "main.py").is_symlink())

    def _assert_readonly_and_unreadable_clean(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        readonly_kata = workspace / "practice" / "readonly_dir"
        (readonly_kata / ".skeleton").mkdir(parents=True)
        (readonly_kata / ".skeleton" / "main.py").write_text("x\n", encoding="utf-8")
        readonly_kata.chmod(0o555)
        try:
            readonly_run = execute_script(
                resolve_script("reset.sh"),
                [str(readonly_kata)],
                ExecutionContext(workspace, temp_probe_dir),
            )
            self.assertEqual(readonly_run.returncode, 1)
            self.assertIn("권한 오류", readonly_run.stderr)
            self.assertEqual(os.listdir(temp_probe_dir), [])
        finally:
            readonly_kata.chmod(0o755)

        unreadable_kata = workspace / "practice" / "unreadable_source"
        (unreadable_kata / ".skeleton").mkdir(parents=True)
        unreadable_file = unreadable_kata / ".skeleton" / "locked.py"
        unreadable_file.write_text("x\n", encoding="utf-8")
        unreadable_file.chmod(0o000)
        try:
            for shell_binary in available_shells():
                context = ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
                failed = execute_script(resolve_script("reset.sh"), [str(unreadable_kata)], context)
                self.assertNotEqual(failed.returncode, 0)
                leftovers = [
                    name for name in os.listdir(unreadable_kata) if name.startswith(".reset.")
                ]
                self.assertEqual(leftovers, [], f"temp file leaked under {shell_binary}")
                self.assertEqual(
                    os.listdir(temp_probe_dir), [], f"TMPDIR leaked under {shell_binary}"
                )
        finally:
            unreadable_file.chmod(0o644)

    def test_reset_sh_recursive_mv_failure_propagates_error_without_false_success(self) -> None:  # ---- 2
        for shell_binary in available_shells():
            with self.subTest(shell=shell_binary):
                self._assert_recursive_mv_failure_for_shell(shell_binary)

    def _assert_recursive_mv_failure_for_shell(self, shell_binary: str) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            shell_temp = workspace / "tmp_mv"
            shell_temp.mkdir()
            stub_bin = workspace / "stub_bin"
            make_stub_executable(stub_bin, "mv", "#!/bin/sh\nexit 1\n")
            kata_dir = workspace / "practice" / "k1"
            (kata_dir / ".skeleton").mkdir(parents=True)
            (kata_dir / ".skeleton" / "main.py").write_text("CLEAN_SKELETON\n", encoding="utf-8")
            (kata_dir / "main.py").write_text("CORRUPTED_USER\n", encoding="utf-8")

            context = ExecutionContext(
                workspace, shell_temp, shell_binary=shell_binary, extra_bin=stub_bin
            )
            result = execute_script(resolve_script("reset.sh"), ["practice"], context)
            self.assertNotEqual(
                result.returncode,
                0,
                f"{shell_binary} silently returned rc=0 on mv failure: stdout={result.stdout!r}",
            )
            self.assertNotIn("초기화 완료", result.stdout, f"{shell_binary} emitted false success")
            self.assertEqual((kata_dir / "main.py").read_text(encoding="utf-8"), "CORRUPTED_USER\n")
            leaked_kata = [name for name in os.listdir(kata_dir) if name.startswith(".reset.")]
            self.assertEqual(leaked_kata, [], f"{shell_binary} leaked .reset.* on mv failure")
            self.assertEqual(os.listdir(shell_temp), [], f"{shell_binary} leaked TMPDIR")

    def test_reset_sh_recursive_chmod_000_zero_temp_leaks_across_shells(self) -> None:  # ---- 3
        shells = available_shells()
        self.assertIn("/bin/zsh", shells)
        self.assertIn("/bin/bash", shells)
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            self._assert_recursive_locked_dir_zero_leaks(workspace, temp_probe_dir, shells)
            self._assert_recursive_locked_skeleton_file_zero_leaks(workspace, temp_probe_dir, shells)

    def _assert_recursive_locked_dir_zero_leaks(
        self, workspace: Path, temp_probe_dir: Path, shells: list[str]
    ) -> None:
        locked_subdir = workspace / "practice" / "locked_subdir"
        locked_subdir.mkdir(parents=True)
        locked_subdir.chmod(0o000)
        try:
            for index, shell_binary in enumerate(shells):
                shell_temp = temp_probe_dir / f"locked_dir_{index}"
                shell_temp.mkdir()
                context = ExecutionContext(workspace, shell_temp, shell_binary=shell_binary)
                result = execute_script(resolve_script("reset.sh"), ["practice"], context)
                self.assertEqual(result.returncode, 1, f"{shell_binary} did not fail on chmod 000")
                self.assertNotEqual(result.stderr.strip(), "")
                self.assertEqual(
                    os.listdir(shell_temp),
                    [],
                    f"{shell_binary} leaked TMPDIR files on recursive chmod 000",
                )
        finally:
            locked_subdir.chmod(0o755)

    def _assert_recursive_locked_skeleton_file_zero_leaks(
        self, workspace: Path, temp_probe_dir: Path, shells: list[str]
    ) -> None:
        bad_kata = workspace / "practice" / "recursive_locked_kata"
        (bad_kata / ".skeleton").mkdir(parents=True)
        locked_file = bad_kata / ".skeleton" / "locked.py"
        locked_file.write_text("x\n", encoding="utf-8")
        locked_file.chmod(0o000)
        try:
            for index, shell_binary in enumerate(shells):
                shell_temp = temp_probe_dir / f"locked_skel_{index}"
                shell_temp.mkdir()
                context = ExecutionContext(workspace, shell_temp, shell_binary=shell_binary)
                result = execute_script(resolve_script("reset.sh"), ["practice"], context)
                self.assertEqual(result.returncode, 1, f"{shell_binary} did not fail on locked skel")
                self.assertNotEqual(result.stderr.strip(), "")
                self.assertEqual(
                    os.listdir(shell_temp),
                    [],
                    f"{shell_binary} leaked TMPDIR files on recursive locked skeleton file",
                )
        finally:
            locked_file.chmod(0o644)

    def test_reset_sh_cdpath_cwe59_confinement_across_shells(self) -> None:  # ---- 4
        with tempfile.TemporaryDirectory() as temp_root:
            root = Path(temp_root).resolve()
            outside = root / "outside"
            (outside / "kata" / ".skeleton").mkdir(parents=True)
            (outside / "kata" / ".skeleton" / "victim.txt").write_text("PWNED\n", encoding="utf-8")
            victim_file = outside / "kata" / "victim.txt"
            victim_file.write_text("SAFE_OUTSIDE\n", encoding="utf-8")

            workspace = root / "workspace"
            (workspace / "practice").mkdir(parents=True)
            os.symlink(str(outside), workspace / "practice" / "sym_escape")
            (workspace / "decoy" / "practice" / "sym_escape" / "kata" / ".skeleton").mkdir(
                parents=True
            )

            for shell_binary in available_shells():
                self._assert_cdpath_escape_blocked_for_shell(shell_binary, workspace, victim_file)

    def _assert_cdpath_escape_blocked_for_shell(
        self,
        shell_binary: str,
        workspace: Path,
        victim_file: Path,
    ) -> None:
        shell_temp = workspace / f"tmp_cdpath_{Path(shell_binary).name}_{os.getpid()}"
        shell_temp.mkdir(exist_ok=True)
        decoy_context = ExecutionContext(
            workspace,
            shell_temp,
            shell_binary=shell_binary,
            extra_env=(("CDPATH", str(workspace / "decoy")),),
        )
        escape_run = execute_script(
            resolve_script("reset.sh"), ["practice/sym_escape/kata"], decoy_context
        )
        self.assertEqual(escape_run.returncode, 1, f"{shell_binary} bypassed CWE-59 via CDPATH")
        self.assertEqual(victim_file.read_text(encoding="utf-8"), "SAFE_OUTSIDE\n")
        self.assertEqual(os.listdir(shell_temp), [])

    def test_fifo_broken_symlink_and_binary_safety(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "fault_items"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            (skeleton_dir / "main.py").write_text("# @snippet needle_token\n", encoding="utf-8")
            os.mkfifo(skeleton_dir / "fifo_entry")
            (kata_dir / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00needle_token\x00")
            os.symlink(str(workspace / "nonexistent_target"), kata_dir / "dangling_link")

            context = ExecutionContext(workspace, temp_probe_dir)
            reset_run = execute_script(resolve_script("reset.sh"), [str(kata_dir)], context, timeout=3.0)
            self.assertEqual(reset_run.returncode, 0, reset_run.stderr)
            self.assertTrue((kata_dir / "main.py").is_file())

            for script_name in ("locate.sh", "snippets.sh"):
                search_run = execute_script(
                    resolve_script(script_name), ["needle_token"], context, timeout=3.0
                )
                self.assertEqual(search_run.returncode, 0, search_run.stderr)
                self.assertIn("main.py", search_run.stdout)
                self.assertNotIn("Binary file", search_run.stdout)
                self.assertNotIn("image.png", search_run.stdout)

    def test_missing_compiler_and_sigpipe_clean_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / "no_compiler"
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
            (kata_dir / "test.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")

            minimal_environment = {
                "PATH": "/bin",
                "TMPDIR": str(temp_probe_dir),
                "LC_ALL": "C",
            }
            for script_name in ("run.sh", "test.sh"):
                result = subprocess.run(
                    ["/bin/bash", str(resolve_script(script_name)), str(kata_dir)],
                    cwd=str(workspace),
                    env=minimal_environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("clang++", result.stderr)
                self.assertEqual(os.listdir(temp_probe_dir), [])

            self._assert_help_pipe_clean_with_pipefail(workspace, temp_probe_dir)

    def _assert_help_pipe_clean_with_pipefail(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        full_help = execute_script(
            resolve_script("help.sh"), [], ExecutionContext(workspace, temp_probe_dir)
        )
        self.assertEqual(full_help.returncode, 0, full_help.stderr)
        expected_first_line = full_help.stdout.splitlines()[0]
        self.assertTrue(expected_first_line.strip())

        allowed_pipe_codes = (0, 128 + signal.SIGPIPE)
        for shell_binary in available_shells():
            pipe_run = subprocess.run(
                [shell_binary, "-c", f'set -o pipefail; "{resolve_script("help.sh")}" | head -n 1'],
                cwd=str(workspace),
                env=build_isolated_env(
                    ExecutionContext(workspace, temp_probe_dir, shell_binary=shell_binary)
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertIn(
                pipe_run.returncode,
                allowed_pipe_codes,
                f"{shell_binary} pipefail rc={pipe_run.returncode} stderr={pipe_run.stderr!r}",
            )
            self.assertEqual(pipe_run.stdout, f"{expected_first_line}\n")
            self.assertEqual(pipe_run.stderr, "")
            self.assertEqual(os.listdir(temp_probe_dir), [])


if __name__ == "__main__":
    unittest.main()

# ======== 노트 ========
# 1 크로스셸(bash/zsh) CWE-59 워크스페이스 격리 검증
#   설명: 상대 조상 심링크, 절대 경로 조상 심링크, ../ 경로 탈출 3대 벡터가 bash 3.2·bash 5.3·zsh 5.9 모두에서 동일하게 차단(rc=1)됨을 보장한다.
#   관련: MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html), ISO/IEC 25010:2023 Security
#   개념: 크로스셸 보안 차분 검증
# 2 재귀 reset.sh mv 실패 시 POSIX set -e 전파 및 bash/zsh 무누수 검증
#   설명: restore_kata_from_skeleton을 if ! 조건으로 감싸면 POSIX.1-2024 errexit가 호출 체인 전체에서 비활성화되어 mv 실패가 rc=0 및 .reset.* 누수로 은폐되므로, 스텁 mv(exit 1)로 bash/zsh 전수 비0 종료·거짓 성공 차단·.reset.*/TMPDIR 누수 0건을 영구 회귀 검증한다.
#   관련: POSIX.1-2024 `set -e` (errexit) AND-OR/if semantics (https://pubs.opengroup.org/onlinepubs/9799919799/), ISTQB CTFL v4.0.1 §4.3, 『유닛 테스팅 단위 테스트』 Ch.4, 『레거시코드활용전략』
#   개념: errexit 의미론 보존, 실패 전파 회귀 검증
# 3 재귀 reset.sh chmod 000 오류 전파 및 bash/zsh 임시파일 무누수 검증
#   설명: 재귀 탐색/잠긴 스켈레톤 실패 시 bash 3.2·bash 5.3·zsh 5.9 모두에서 rc=1·stderr 진단과 TMPDIR 누수 0건(EXIT/ZERR 트랩 및 명시적 해제)을 검증한다.
#   관련: POSIX.1-2024 trap/pipefail, NIST SP 800-218 SSDF RV.1, 『실용주의 프로그래머』 Ch.8, ISTQB CTFL v4.0.1 §4.3, 『유닛 테스팅 단위 테스트』 Ch.4
#   개념: 크로스셸 오류 전파, 자원 회수, 파이프 오라클 강화
# 4 CDPATH 환경변수 오염에 의한 CWE-59 격리 우회 차단 검증
#   설명: 워크스페이스 내부 미끼 경로를 CDPATH에 주입한 심링크 탈출 시도가 bash 3.2·bash 5.3·zsh 5.9 전수에서 rc=1·외부 파일 무훼손·TMPDIR 무누수로 차단됨을 검증한다.
#   관련: POSIX.1-2024 cd(1) CDPATH (https://pubs.opengroup.org/onlinepubs/9799919799/), MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html), NIST SP 800-218 SSDF RV.1
#   개념: CDPATH 미끼 방어, CWE-59 워크스페이스 격리
