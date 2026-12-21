# ---
# title: tests/test_scripts_idempotency.py
# description: scripts/*.sh 6종의 정적 검증·멱등성·임시 파일 무누수·CWE-59 워크스페이스 경계 격리 회귀 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] handcrafted 트랙 공통 scripts/*.sh(doctree SSOT 2.0.0)에서 발생한 mktemp 임시 디렉토리 누수,
#   공백·특수문자 경로 처리 결함, 옵션 주입·OpenJDK JEP 330 @argfile 우회·pipefail 실패,
#   CWE-59 트랙 루트 외부·심링크 탈출, .skeleton 0111/0444·읽기전용 카타·.DS_Store·0755 실행비트·누락 TMPDIR,
#   SQL /* */ 블록 주석·단일따옴표 상태기계·11종 키워드·읽기불가 파일·단어 경계(SELECTOR)·인라인 주석(SELECT/*c*/1),
#   GREP_OPTIONS 반전·NO_COLOR ANSI 누출·grep 종료코드 2 전파, FREERIDE_TRACK_ROOT 미준수,
#   snippets.sh 값 누락 옵션·--export-path/--export-blog-dir, help.sh -h/-V 초과 인자,
#   .ts/.js/.sh 미지원, .book-sources/ 무시 누락을 응집도 높은 회귀 클래스들로 영구 고정한다.
#   참고: 『리팩터링 2판』 Ch.6·Ch.7(Extract Module, Extract Class), 『소프트웨어 아키텍처 The Hard Parts』,
#   『읽기 쉬운 코드』 Ch.2–3, 『Code Complete 2』 Ch.7·8·11, 『실용주의 프로그래머』 Ch.2·Ch.8,
#   『유닛 테스팅 단위 테스트』 Ch.4, ISTQB CTFL v4.0.1 §4.3,
#   Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4,
#   ISO/IEC 9075 (SQL Lexical Syntax), NIST SP 800-218 SSDF RV.1,
#   OpenJDK JEP 330 (https://openjdk.org/jeps/330), ISO/IEC 25010:2023, POSIX.1-2024 §12.2, PEP 8, PEP 257,
#   clig.dev, no-color.org, Google Shell Style Guide, MITRE CWE-59/CWE-88/CWE-367.
# [동작] 준비: 격리된 임시 작업 공간·TMPDIR·스텁 PATH·환경 변수(GREP_OPTIONS/NO_COLOR/FREERIDE_TRACK_ROOT) 생성 →
#   실행: scripts/*.sh 6종을 실제 subprocess로 2회 연속 실행 및 bash -n/shellcheck/git check-ignore 수행 →
#   단언: 종료 코드·출력·파일 바이트/권한 멱등성(f(f(x))==f(x)), CWE-59 트랙 루트 격리,
#   JEP 330 @argfile 방어, SQL 블록 주석·단어 경계·인라인 주석·GREP_OPTIONS·NO_COLOR·FREERIDE_TRACK_ROOT·.ts/.js/.sh 계약과 TMPDIR 누수 0건 검증
# [확인] python3 -B -m unittest, /usr/bin/python3 -B -m unittest, pytest, arch-fitness.py --strict, source-header lint --strict ., ruff check 통과
# [한계] 격리 실행 환경에서 java·tsx·node 런타임 직접 실행 대신 격리 PATH의 스텁 실행기로 위임·인자 전달 동작을 검증한다.
"""Regression, idempotency, hygiene, and confinement tests for the six canonical track scripts."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from tests._script_test_harness import (
        REPO_ROOT,
        SCRIPT_NAMES,
        SCRIPTS_DIR,
        ExecutionContext,
        capture_tree_snapshot,
        make_stub_executable,
        run_track_script,
    )
except ModuleNotFoundError:
    from _script_test_harness import (  # type: ignore[no-redef]
        REPO_ROOT,
        SCRIPT_NAMES,
        SCRIPTS_DIR,
        ExecutionContext,
        capture_tree_snapshot,
        make_stub_executable,
        run_track_script,
    )


def _run_script(
    script_name: str,
    arguments: list[str],
    working_dir: Path,
    temp_probe_dir: Path,
    extra_bin: Path | None = None,
    extra_env: tuple[tuple[str, str], ...] = (),
) -> subprocess.CompletedProcess[str]:
    context = ExecutionContext(
        working_dir, temp_probe_dir, extra_bin=extra_bin, extra_env=extra_env
    )
    return run_track_script(script_name, arguments, context)


class TestScriptsStaticAndMetadata(unittest.TestCase):
    """Static syntax, shellcheck, and .gitignore checks."""

    def test_all_scripts_exist_executable_and_pass_bash_n(self) -> None:
        for script_name in SCRIPT_NAMES:
            script_path = SCRIPTS_DIR / script_name
            self.assertTrue(script_path.is_file(), f"missing script: {script_path}")
            self.assertTrue(
                os.access(script_path, os.X_OK), f"script not executable: {script_path}"
            )
            syntax_result = subprocess.run(
                ["bash", "-n", str(script_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                syntax_result.returncode,
                0,
                f"bash -n failed for {script_name}: {syntax_result.stderr}",
            )

    def test_all_scripts_pass_shellcheck(self) -> None:
        shellcheck_bin = Path.home() / "githubs" / "bin" / "shellcheck"
        if not shellcheck_bin.exists():
            discovered = shutil.which("shellcheck")
            if not discovered:
                self.skipTest("shellcheck not found")
            shellcheck_bin = Path(discovered)
        lint_result = subprocess.run(
            [str(shellcheck_bin), *(str(SCRIPTS_DIR / name) for name in SCRIPT_NAMES)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            lint_result.returncode,
            0,
            f"shellcheck reported issues:\n{lint_result.stdout}\n{lint_result.stderr}",
        )

    def test_gitignore_ignores_book_sources(self) -> None:
        gitignore_path = REPO_ROOT / ".gitignore"
        self.assertTrue(gitignore_path.is_file(), ".gitignore missing")
        lines = [
            line.strip()
            for line in gitignore_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertTrue(
            any(".book-sources/" in line and not line.startswith("#") for line in lines),
            ".gitignore must ignore .book-sources/",
        )
        with tempfile.TemporaryDirectory() as temp_root:
            repo_dir = Path(temp_root).resolve()
            subprocess.run(
                ["git", "init", "-q"],
                cwd=str(repo_dir),
                check=True,
                capture_output=True,
            )
            shutil.copy2(gitignore_path, repo_dir / ".gitignore")
            book_sources_dir = repo_dir / ".book-sources"
            book_sources_dir.mkdir()
            target_dir = repo_dir / "dummy_target"
            target_dir.mkdir()
            os.symlink(str(target_dir), book_sources_dir / "sample-book")
            check_result = subprocess.run(
                ["git", "check-ignore", "-q", ".book-sources/sample-book"],
                cwd=str(repo_dir),
                check=False,
            )
            self.assertEqual(
                check_result.returncode,
                0,
                ".book-sources symlink not ignored by .gitignore",
            )


class TestHelpLocateSnippetsRegression(unittest.TestCase):
    """Regression and idempotency checks for help.sh, locate.sh, and snippets.sh."""

    def test_help_sh_idempotency_and_flags(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            for arguments in ([], ["-h"], ["--help"]):
                first_run = _run_script("help.sh", arguments, workspace, temp_probe_dir)
                second_run = _run_script("help.sh", arguments, workspace, temp_probe_dir)
                self.assertEqual(first_run.returncode, 0)
                self.assertEqual(first_run.returncode, second_run.returncode)
                self.assertEqual(first_run.stdout, second_run.stdout)
                self.assertEqual(first_run.stderr, "")
                self.assertEqual(second_run.stderr, "")
                self.assertIn("./scripts/run.sh", first_run.stdout)
                self.assertEqual(os.listdir(temp_probe_dir), [])
            for version_flag in (["-V"], ["--version"]):
                version_run = _run_script("help.sh", version_flag, workspace, temp_probe_dir)
                self.assertEqual(version_run.returncode, 0)
                self.assertEqual(version_run.stdout, "help.sh 2.0.0\n")
                self.assertEqual(version_run.stderr, "")

    def test_help_sh_rejects_extra_args_and_invalid_flags(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            rejected_vectors = (
                ["-h", "extra"],
                ["--help", "extra"],
                ["-V", "extra"],
                ["--version", "extra"],
                ["--bogus"],
                ["arg1", "arg2"],
            )
            for arguments in rejected_vectors:
                result = _run_script("help.sh", arguments, workspace, temp_probe_dir)
                self.assertEqual(result.returncode, 2, f"expected exit 2 for help.sh {arguments}")
                self.assertEqual(result.stdout, "", f"help.sh {arguments} leaked stdout")
                self.assertNotEqual(result.stderr.strip(), "")
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_locate_and_snippets_binary_fixed_string_and_grep_error_rc2(self) -> None:  # ---- 1
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            (workspace / "practice").mkdir()
            (workspace / "practice" / "note.txt").write_text("fooXbar\ntoken_hit\n", encoding="utf-8")
            (workspace / "practice" / "img.png").write_bytes(b"\x89PNG\x00token_hit\x00")
            self._assert_binary_and_fixed_string_grep(workspace, temp_probe_dir)
            self._assert_grep_exit_code_2_propagated(workspace, temp_probe_dir)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_binary_and_fixed_string_grep(self, workspace: Path, temp_probe_dir: Path) -> None:
        for script_name in ("locate.sh", "snippets.sh"):
            hit_run = _run_script(script_name, ["token_hit"], workspace, temp_probe_dir)
            self.assertEqual(hit_run.returncode, 0, hit_run.stderr)
            self.assertIn("note.txt", hit_run.stdout)
            self.assertNotIn("Binary file", hit_run.stdout)
            self.assertNotIn("img.png", hit_run.stdout)

            regex_run = _run_script(script_name, ["foo.bar"], workspace, temp_probe_dir)
            self.assertEqual(regex_run.returncode, 0, regex_run.stderr)
            self.assertEqual(regex_run.stdout, "", f"{script_name} treated '.' as regex wildcard")

            miss_run = _run_script(script_name, ["__no_such_token__"], workspace, temp_probe_dir)
            self.assertEqual(miss_run.returncode, 0, miss_run.stderr)
            self.assertEqual(miss_run.stdout, "")
            self.assertEqual(miss_run.stderr, "")

    def _assert_grep_exit_code_2_propagated(self, workspace: Path, temp_probe_dir: Path) -> None:
        locked_file = workspace / "practice" / "locked.txt"
        locked_file.write_text("token_hit\n", encoding="utf-8")
        locked_file.chmod(0o000)
        try:
            for script_name in ("locate.sh", "snippets.sh"):
                error_run = _run_script(script_name, ["token_hit"], workspace, temp_probe_dir)
                self.assertEqual(
                    error_run.returncode,
                    2,
                    f"{script_name} swallowed grep rc=2 on unreadable file",
                )
                self.assertNotEqual(error_run.stderr.strip(), "")
        finally:
            locked_file.chmod(0o644)

    def test_snippets_sh_missing_option_value_and_flag_like_values(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            mock_bin = workspace / "mock_bin"
            make_stub_executable(
                mock_bin,
                "doctree",
                "#!/usr/bin/env bash\nprintf 'MOCK:%s\\n' \"$*\"\nexit 7\n",
            )
            value_flags = ("--verify", "--reviewer", "--path", "--export-path", "--export-blog-dir")
            for flag in value_flags:
                offline_run = _run_script("snippets.sh", [flag], workspace, temp_probe_dir)
                self.assertEqual(offline_run.returncode, 2, f"offline {flag} missing value must exit 2")
                self.assertIn("값이 필요합니다", offline_run.stderr)
                online_run = _run_script(
                    "snippets.sh", [flag], workspace, temp_probe_dir, extra_bin=mock_bin
                )
                self.assertEqual(online_run.returncode, 2, f"online {flag} missing value must exit 2")
                self.assertIn("값이 필요합니다", online_run.stderr)

            dash_value_offline = _run_script(
                "snippets.sh", ["--verify", "-dash-symbol"], workspace, temp_probe_dir
            )
            self.assertEqual(dash_value_offline.returncode, 1)
            dash_value_online = _run_script(
                "snippets.sh",
                ["--verify", "-dash-symbol"],
                workspace,
                temp_probe_dir,
                extra_bin=mock_bin,
            )
            self.assertEqual(dash_value_online.returncode, 7)
            self.assertEqual(dash_value_online.stdout, "MOCK:snippet --verify -dash-symbol\n")
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_locate_sh_missing_dirs_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()

            empty_run = _run_script("locate.sh", ["--tree"], workspace, temp_probe_dir)
            self.assertEqual(empty_run.returncode, 0)
            self.assertEqual(empty_run.stdout, "")

            kata_dir = workspace / "practice" / "도서 1" / "01 장"
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.py").write_text("print('hello -flag [item]')\n", encoding="utf-8")

            first_run = _run_script("locate.sh", [], workspace, temp_probe_dir)
            second_run = _run_script("locate.sh", ["--tree"], workspace, temp_probe_dir)
            empty_arg_tree = _run_script("locate.sh", [""], workspace, temp_probe_dir)
            self.assertEqual(first_run.returncode, 0)
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertEqual(empty_arg_tree.returncode, 0)
            self.assertEqual(empty_arg_tree.stdout, first_run.stdout)
            self.assertIn("practice/도서 1/01 장/main.py", first_run.stdout)

            rejected_dash = _run_script("locate.sh", ["-flag"], workspace, temp_probe_dir)
            self.assertEqual(rejected_dash.returncode, 2)
            self.assertNotEqual(rejected_dash.stderr.strip(), "")
            dash_first = _run_script("locate.sh", ["--", "-flag"], workspace, temp_probe_dir)
            dash_second = _run_script("locate.sh", ["--", "-flag"], workspace, temp_probe_dir)
            self.assertEqual(dash_first.returncode, 0)
            self.assertEqual(dash_first.stdout, dash_second.stdout)
            self.assertIn("-flag", dash_first.stdout)

            for invalid_args in (["--unknown-flag"], ["--"], ["--", ""], ["a", "b"]):
                self.assertEqual(
                    _run_script("locate.sh", invalid_args, workspace, temp_probe_dir).returncode,
                    2,
                    f"expected exit 2 for locate.sh {invalid_args}",
                )
            self.assertEqual(_run_script("locate.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
            version_run = _run_script("locate.sh", ["--version"], workspace, temp_probe_dir)
            self.assertEqual(version_run.returncode, 0)
            self.assertEqual(version_run.stdout, "locate.sh 2.0.0\n")
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_snippets_sh_fallback_and_doctree_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()

            self.assertEqual(_run_script("snippets.sh", [], workspace, temp_probe_dir).returncode, 0)

            practice_dir = workspace / "practice" / "한글 책"
            practice_dir.mkdir(parents=True)
            (practice_dir / "main.py").write_text("# @snippet demo_func\n", encoding="utf-8")

            first_run = _run_script("snippets.sh", [], workspace, temp_probe_dir)
            second_run = _run_script("snippets.sh", [""], workspace, temp_probe_dir)
            self.assertEqual(first_run.returncode, 0)
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertIn("demo_func", first_run.stdout)

            doctree_only_flags = (
                ["--status"],
                ["--verify", "sym"],
                ["--export"],
                ["--export-path", "/tmp/out.md"],
                ["--export-blog"],
                ["--export-blog-dir", "/tmp/blog"],
                ["--include-unverified"],
            )
            for flag_args in doctree_only_flags:
                failed_run = _run_script("snippets.sh", flag_args, workspace, temp_probe_dir)
                self.assertEqual(failed_run.returncode, 1, f"expected exit 1 for {flag_args}")
                self.assertNotEqual(failed_run.stderr.strip(), "")

            for usage_error_args in (["--unknown-flag"], ["-z"], ["--"], ["--", ""], ["a", "b"]):
                self.assertEqual(
                    _run_script("snippets.sh", usage_error_args, workspace, temp_probe_dir).returncode,
                    2,
                    f"expected exit 2 for {usage_error_args}",
                )
            self.assertEqual(_run_script("snippets.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
            self.assertEqual(
                _run_script("snippets.sh", ["--version"], workspace, temp_probe_dir).stdout,
                "snippets.sh 2.0.0\n",
            )
            self._assert_snippets_doctree_delegation(workspace, temp_probe_dir)

    def _assert_snippets_doctree_delegation(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        mock_bin = workspace / "mock_bin"
        make_stub_executable(
            mock_bin,
            "doctree",
            "#!/usr/bin/env bash\nprintf 'MOCK:%s\\n' \"$*\"\nexit 7\n",
        )
        delegated_help = _run_script(
            "snippets.sh", ["--help"], workspace, temp_probe_dir, extra_bin=mock_bin
        )
        delegated_version = _run_script(
            "snippets.sh", ["--version"], workspace, temp_probe_dir, extra_bin=mock_bin
        )
        self.assertEqual(delegated_help.returncode, 0)
        self.assertEqual(delegated_version.returncode, 0)
        self.assertEqual(delegated_version.stdout, "snippets.sh 2.0.0\n")
        delegated_first = _run_script(
            "snippets.sh", ["--verify", "my_sym"], workspace, temp_probe_dir, extra_bin=mock_bin
        )
        delegated_second = _run_script(
            "snippets.sh", ["--verify", "my_sym"], workspace, temp_probe_dir, extra_bin=mock_bin
        )
        self.assertEqual(delegated_first.returncode, 7)
        self.assertEqual(delegated_first.stdout, "MOCK:snippet --verify my_sym\n")
        self.assertEqual(delegated_first.stdout, delegated_second.stdout)
        track_root_run = _run_script(
            "snippets.sh",
            ["--export", "--export-path", "/tmp/out.md"],
            workspace,
            temp_probe_dir,
            extra_bin=mock_bin,
            extra_env=(("FREERIDE_TRACK_ROOT", str(workspace)),),
        )
        self.assertEqual(track_root_run.returncode, 7)
        self.assertEqual(
            track_root_run.stdout,
            f"MOCK:snippet --path={workspace} --export --export-path /tmp/out.md\n",
        )
        explicit_path_run = _run_script(
            "snippets.sh",
            ["--path", "/custom/root", "--status"],
            workspace,
            temp_probe_dir,
            extra_bin=mock_bin,
            extra_env=(("FREERIDE_TRACK_ROOT", str(workspace)),),
        )
        self.assertEqual(explicit_path_run.stdout, "MOCK:snippet --path /custom/root --status\n")
        self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_locate_and_snippets_no_color_grep_options_and_track_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            empty_cwd = workspace / "empty_cwd"
            empty_cwd.mkdir()
            (workspace / "practice" / "book").mkdir(parents=True)
            (workspace / "practice" / "book" / "main.py").write_text(
                "# @snippet hygiene_token\nother_line\n", encoding="utf-8"
            )
            (workspace / "tips").mkdir()
            (workspace / "tips" / "note.md").write_text("# @snippet hygiene_token\n", encoding="utf-8")

            color_env = (("NO_COLOR", "1"), ("GREP_OPTIONS", "--color=always"))
            invert_env = (("GREP_OPTIONS", "-v"),)
            root_env = (("FREERIDE_TRACK_ROOT", str(workspace)),)
            for script_name in ("locate.sh", "snippets.sh"):
                color_run = _run_script(
                    script_name, ["hygiene_token"], workspace, temp_probe_dir, extra_env=color_env
                )
                self.assertEqual(color_run.returncode, 0, color_run.stderr)
                self.assertIn("hygiene_token", color_run.stdout)
                self.assertNotIn("\x1b", color_run.stdout, f"{script_name} leaked ANSI escape")

                invert_run = _run_script(
                    script_name, ["hygiene_token"], workspace, temp_probe_dir, extra_env=invert_env
                )
                self.assertEqual(invert_run.returncode, 0, invert_run.stderr)
                self.assertIn("hygiene_token", invert_run.stdout)
                self.assertNotIn("other_line", invert_run.stdout)

                track_run = _run_script(
                    script_name, ["hygiene_token"], empty_cwd, temp_probe_dir, extra_env=root_env
                )
                self.assertEqual(track_run.returncode, 0, track_run.stderr)
                self.assertIn("hygiene_token", track_run.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])


class TestResetRegressionAndConfinement(unittest.TestCase):
    """Regression, idempotency, and CWE-59 workspace-confinement checks for reset.sh."""

    def _prepare_special_reset_workspace(
        self, workspace: Path, special_names: list[str]
    ) -> None:
        for index, name in enumerate(special_names):
            kata_dir = workspace / "practice" / name
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            original_bytes = f"# clean {index}\nprint({index})\n".encode()
            (skeleton_dir / "main.py").write_bytes(original_bytes)
            (skeleton_dir / "test.sql").write_bytes(b"SELECT 1;\n")
            (kata_dir / "main.py").write_bytes(b"BROKEN")
            (kata_dir / "main.py").chmod(0o444)
            outside_file = workspace / f"outside_{index}.txt"
            outside_file.write_text("DO NOT OVERWRITE", encoding="utf-8")
            os.symlink(str(outside_file), kata_dir / "test.sql")

    def test_reset_sh_special_paths_symlinks_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            special_names = [
                " leading space ",
                "-dash-kata",
                "한글 공백 (실습) [1]",
                "line1\nline2",
            ]
            self._prepare_special_reset_workspace(workspace, special_names)

            first_run = _run_script("reset.sh", ["practice/"], workspace, temp_probe_dir)
            first_snapshot = capture_tree_snapshot(workspace / "practice")
            second_run = _run_script("reset.sh", ["practice"], workspace, temp_probe_dir)
            second_snapshot = capture_tree_snapshot(workspace / "practice")

            self.assertEqual(first_run.returncode, 0, first_run.stderr)
            self.assertEqual(second_run.returncode, 0, second_run.stderr)
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertEqual(first_snapshot, second_snapshot)
            self._assert_special_katas_restored(workspace, special_names)
            self._assert_reset_error_and_flag_contracts(workspace, temp_probe_dir)

    def _assert_special_katas_restored(self, workspace: Path, special_names: list[str]) -> None:
        for index, name in enumerate(special_names):
            kata_dir = workspace / "practice" / name
            self.assertEqual(
                (kata_dir / "main.py").read_bytes(),
                f"# clean {index}\nprint({index})\n".encode(),
            )
            self.assertEqual(stat.S_IMODE((kata_dir / "main.py").stat().st_mode), 0o644)
            self.assertFalse((kata_dir / "test.sql").is_symlink())
            self.assertEqual((kata_dir / "test.sql").read_bytes(), b"SELECT 1;\n")
            self.assertEqual(
                (workspace / f"outside_{index}.txt").read_text(), "DO NOT OVERWRITE"
            )

    def _assert_reset_error_and_flag_contracts(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        self.assertEqual(_run_script("reset.sh", ["-dash-kata"], workspace, temp_probe_dir).returncode, 2)
        dash_result = _run_script("reset.sh", ["--", "-dash-kata"], workspace, temp_probe_dir)
        self.assertEqual(dash_result.returncode, 0, dash_result.stderr)

        collision_kata = workspace / "practice" / "dir_collision"
        (collision_kata / ".skeleton").mkdir(parents=True)
        (collision_kata / ".skeleton" / "main.py").write_text("ok\n", encoding="utf-8")
        (collision_kata / "main.py").mkdir()
        collision_run = _run_script("reset.sh", [str(collision_kata)], workspace, temp_probe_dir)
        self.assertNotEqual(collision_run.returncode, 0)
        self.assertTrue((collision_kata / "main.py").is_dir())

        for invalid_args in ([], [""], ["nonexistent_xyz"], ["practice", "extra"], ["--bogus"]):
            self.assertNotEqual(
                _run_script("reset.sh", invalid_args, workspace, temp_probe_dir).returncode, 0
            )
        self.assertEqual(_run_script("reset.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
        self.assertEqual(
            _run_script("reset.sh", ["--version"], workspace, temp_probe_dir).stdout,
            "reset.sh 2.0.0\n",
        )
        self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_reset_sh_rejects_symlink_target_path_cwe59(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            root = Path(temp_root).resolve()
            external_dir = root / "external_dir"
            (external_dir / ".skeleton").mkdir(parents=True)
            (external_dir / ".skeleton" / "main.py").write_text("EVIL\n", encoding="utf-8")
            (external_dir / "main.py").write_text("PROTECTED\n", encoding="utf-8")

            workspace = root / "workspace"
            temp_probe_dir = workspace / "tmp_probe"
            (workspace / "practice").mkdir(parents=True)
            temp_probe_dir.mkdir(parents=True)
            os.symlink(str(external_dir), workspace / "practice" / "sym_kata")
            os.symlink(str(root / "nonexistent"), workspace / "dangling_kata")
            (workspace / "practice" / "dangling_kata" / ".skeleton").mkdir(parents=True)
            (workspace / "practice" / "dangling_kata" / ".skeleton" / "main.py").write_text(
                "X\n", encoding="utf-8"
            )

            symlink_arguments = (
                "practice/sym_kata",
                "practice/sym_kata/",
                "practice/sym_kata/.",
                "sym_kata",
                "sym_kata/",
                "dangling_kata",
            )
            for target_argument in symlink_arguments:
                result = _run_script("reset.sh", [target_argument], workspace, temp_probe_dir)
                self.assertEqual(
                    result.returncode, 1, f"expected rc=1 for {target_argument}: {result.stdout}"
                )
                self.assertNotEqual(result.stderr.strip(), "")
            self.assertEqual((external_dir / "main.py").read_text(encoding="utf-8"), "PROTECTED\n")
            self.assertFalse((workspace / "practice" / "dangling_kata" / "main.py").exists())
            self._assert_in_workspace_symlinks_rejected(workspace, temp_probe_dir)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_in_workspace_symlinks_rejected(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        internal_other = workspace / "internal_other"
        (internal_other / "kata" / ".skeleton").mkdir(parents=True)
        (internal_other / "kata" / ".skeleton" / "victim.txt").write_text("OVERWRITTEN\n", encoding="utf-8")
        (internal_other / "kata" / "victim.txt").write_text("SAFE_INTERNAL\n", encoding="utf-8")
        os.symlink(str(internal_other), workspace / "practice" / "internal_leaf_link")
        leaf_result = _run_script("reset.sh", ["practice/internal_leaf_link"], workspace, temp_probe_dir)
        self.assertEqual(leaf_result.returncode, 1, "in-workspace leaf symlink target allowed")
        self.assertIn("보안 오류", leaf_result.stderr)
        self.assertEqual(
            (internal_other / "kata" / "victim.txt").read_text(encoding="utf-8"), "SAFE_INTERNAL\n"
        )

        internal_skeleton_source = workspace / "internal_skeleton_source"
        internal_skeleton_source.mkdir()
        (internal_skeleton_source / "leaked.py").write_text("LEAKED\n", encoding="utf-8")
        internal_skeleton_kata = workspace / "practice" / "internal_skeleton_kata"
        internal_skeleton_kata.mkdir(parents=True)
        os.symlink(str(internal_skeleton_source), internal_skeleton_kata / ".skeleton")
        skeleton_result = _run_script("reset.sh", [str(internal_skeleton_kata)], workspace, temp_probe_dir)
        self.assertEqual(skeleton_result.returncode, 1, "in-workspace .skeleton symlink allowed")
        self.assertIn("보안 오류", skeleton_result.stderr)
        self.assertFalse((internal_skeleton_kata / "leaked.py").exists())

    def _seed_cwe59_escape_fixture(self, root: Path) -> tuple[Path, dict[str, Path]]:
        workspace = root / "workspace"
        (workspace / "practice" / "real_kata" / ".skeleton").mkdir(parents=True)
        (workspace / "practice" / "real_kata" / ".skeleton" / "main.py").write_text("CLEAN\n", encoding="utf-8")
        (workspace / "practice" / "real_kata" / "main.py").write_text("DIRTY\n", encoding="utf-8")
        victims: dict[str, Path] = {}
        for label, directory in (
            ("outside1", root / "outside1" / "kata"),
            ("outside2", root / "outside2" / "kata"),
            ("sibling", root / "workspace_sibling" / "kata"),
        ):
            (directory / ".skeleton").mkdir(parents=True)
            (directory / ".skeleton" / "victim.txt").write_text(f"OVERWRITTEN_{label}\n", encoding="utf-8")
            victim_file = directory / "victim.txt"
            victim_file.write_text(f"SAFE_{label}\n", encoding="utf-8")
            victims[label] = victim_file
        os.symlink(str(root / "outside1"), workspace / "practice" / "escape_dir")
        return workspace, victims

    def test_reset_sh_blocks_workspace_escape_and_ancestor_symlinks_cwe59(self) -> None:  # ---- 2
        with tempfile.TemporaryDirectory() as temp_root:
            root = Path(temp_root).resolve()
            workspace, victims = self._seed_cwe59_escape_fixture(root)
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()

            escape_vectors = (
                "practice/escape_dir/kata",
                "escape_dir/kata",
                f"{workspace}/practice/escape_dir/kata",
                f"{workspace.resolve()}/practice/escape_dir/kata",
                "../outside2/kata",
                "practice/../../outside2/kata",
                str(root / "outside2" / "kata"),
                "../workspace_sibling/kata",
            )
            for vector in escape_vectors:
                result = _run_script("reset.sh", [vector], workspace, temp_probe_dir)
                self.assertEqual(result.returncode, 1, f"CWE-59 vector bypassed: {vector!r}")
                self.assertNotEqual(result.stderr.strip(), "")

            recursive_run = _run_script("reset.sh", ["practice"], workspace, temp_probe_dir)
            self.assertEqual(recursive_run.returncode, 0, recursive_run.stderr)
            self.assertEqual((workspace / "practice" / "real_kata" / "main.py").read_text(encoding="utf-8"), "CLEAN\n")
            for label, victim_file in victims.items():
                self.assertEqual(victim_file.read_text(encoding="utf-8"), f"SAFE_{label}\n")
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_reset_sh_permissions_ds_store_exec_bit_and_missing_tmpdir(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            self._assert_skeleton_dir_permission_guards(workspace, temp_probe_dir)
            self._assert_readonly_kata_dir_guards(workspace, temp_probe_dir)
            self._assert_ds_store_skipped_and_exec_bit_preserved(workspace, temp_probe_dir)
            self._assert_reset_missing_tmpdir_rejected(workspace, temp_probe_dir)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_skeleton_dir_permission_guards(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        for label, mode in (("exec_only_0111", 0o111), ("read_only_0444", 0o444)):
            kata_dir = workspace / "practice" / f"skel_perm_{label}"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            (skeleton_dir / "main.py").write_text("SKELETON\n", encoding="utf-8")
            (kata_dir / "main.py").write_text("USER_SAFE\n", encoding="utf-8")
            skeleton_dir.chmod(mode)
            try:
                result = _run_script("reset.sh", [str(kata_dir)], workspace, temp_probe_dir)
                self.assertEqual(result.returncode, 1, f"{label}: {result.stdout}")
                self.assertIn("권한 오류", result.stderr, f"{label} bypassed .skeleton perm guard")
                self.assertEqual((kata_dir / "main.py").read_text(encoding="utf-8"), "USER_SAFE\n")
                leaked = [name for name in os.listdir(kata_dir) if name.startswith(".reset.")]
                self.assertEqual(leaked, [])
            finally:
                skeleton_dir.chmod(0o755)

    def _assert_readonly_kata_dir_guards(self, workspace: Path, temp_probe_dir: Path) -> None:
        for label, populate in (("empty_skel", False), ("populated_skel", True)):
            kata_dir = workspace / "practice" / f"ro_kata_{label}"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            if populate:
                (skeleton_dir / "main.py").write_text("CLEAN\n", encoding="utf-8")
            kata_dir.chmod(0o555)
            try:
                result = _run_script("reset.sh", [str(kata_dir)], workspace, temp_probe_dir)
                self.assertEqual(result.returncode, 1, f"{label} readonly kata must exit 1")
                self.assertIn("권한 오류", result.stderr, f"{label} bypassed -w kata_dir guard")
            finally:
                kata_dir.chmod(0o755)

    def _assert_ds_store_skipped_and_exec_bit_preserved(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        for label, ds_mode in (("normal_ds", 0o644), ("unreadable_ds", 0o000)):
            kata_dir = workspace / "practice" / f"ds_kata_{label}"
            skeleton_dir = kata_dir / ".skeleton"
            skeleton_dir.mkdir(parents=True)
            (skeleton_dir / "main.py").write_text("CLEAN_DS\n", encoding="utf-8")
            ds_store = skeleton_dir / ".DS_Store"
            ds_store.write_bytes(b"macos-finder-junk")
            ds_store.chmod(ds_mode)
            try:
                result = _run_script("reset.sh", [str(kata_dir)], workspace, temp_probe_dir)
                self.assertEqual(result.returncode, 0, f"{label}: {result.stderr}")
                self.assertEqual((kata_dir / "main.py").read_text(encoding="utf-8"), "CLEAN_DS\n")
                self.assertFalse((kata_dir / ".DS_Store").exists(), f"{label} copied .DS_Store")
            finally:
                ds_store.chmod(0o644)

        exec_kata = workspace / "practice" / "exec_bit_kata"
        (exec_kata / ".skeleton").mkdir(parents=True)
        helper_skel = exec_kata / ".skeleton" / "helper.sh"
        helper_skel.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
        helper_skel.chmod(0o755)
        main_skel = exec_kata / ".skeleton" / "main.py"
        main_skel.write_text("print('ok')\n", encoding="utf-8")
        main_skel.chmod(0o444)
        (exec_kata / "helper.sh").write_text("stale\n", encoding="utf-8")
        (exec_kata / "helper.sh").chmod(0o644)
        exec_run = _run_script("reset.sh", [str(exec_kata)], workspace, temp_probe_dir)
        self.assertEqual(exec_run.returncode, 0, exec_run.stderr)
        self.assertEqual(stat.S_IMODE((exec_kata / "helper.sh").stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((exec_kata / "main.py").stat().st_mode), 0o644)

    def _assert_reset_missing_tmpdir_rejected(self, workspace: Path, temp_probe_dir: Path) -> None:
        kata_dir = workspace / "practice" / "tmpdir_kata"
        (kata_dir / ".skeleton").mkdir(parents=True)
        (kata_dir / ".skeleton" / "main.py").write_text("ok\n", encoding="utf-8")
        missing_temp_dir = str(workspace / "nonexistent_tmpdir_xyz")
        context = ExecutionContext(workspace, temp_probe_dir, custom_tmpdir=missing_temp_dir)
        result = run_track_script("reset.sh", [str(kata_dir)], context)
        self.assertEqual(result.returncode, 1)
        self.assertIn("임시 디렉터리 오류", result.stderr)
        for extra_args in (["-h", "extra"], ["-V", "extra"]):
            extra_run = _run_script("reset.sh", extra_args, workspace, temp_probe_dir)
            self.assertEqual(extra_run.returncode, 2, f"reset.sh {extra_args} must exit 2")
            self.assertEqual(extra_run.stdout, "")


class TestRunAndTestScriptsRegression(unittest.TestCase):
    """Regression, idempotency, CLI-contract, and leak checks for run.sh and test.sh."""

    def _verify_run_sh_cpp_cases(self, workspace: Path, temp_probe_dir: Path) -> None:
        cpp_ok = workspace / "practice" / "한글 C++ 실습"
        cpp_ok.mkdir(parents=True)
        (cpp_ok / "main.cpp").write_text(
            "#include <cstdio>\n"
            "int main(int argc, char** argv) {\n"
            '  std::printf("CPP:%s\\n", argc > 1 ? argv[1] : "none");\n'
            "  return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        first_run = _run_script("run.sh", [str(cpp_ok), "arg 1"], workspace, temp_probe_dir)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after run.sh cpp ok")
        second_run = _run_script("run.sh", [str(cpp_ok), "arg 1"], workspace, temp_probe_dir)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after 2nd run.sh cpp ok")
        self.assertEqual(first_run.returncode, 0, first_run.stderr)
        self.assertEqual(first_run.stdout, "CPP:arg 1\n")
        self.assertEqual(
            (first_run.returncode, first_run.stdout, first_run.stderr),
            (second_run.returncode, second_run.stdout, second_run.stderr),
        )

        cpp_exit_dir = workspace / "practice" / "-cpp-rc"
        cpp_exit_dir.mkdir(parents=True)
        (cpp_exit_dir / "main.cpp").write_text("int main() { return 19; }\n", encoding="utf-8")
        self.assertEqual(_run_script("run.sh", ["-cpp-rc"], workspace, temp_probe_dir).returncode, 2)
        shortcut_run = _run_script("run.sh", ["--", "-cpp-rc"], workspace, temp_probe_dir)
        direct_run = _run_script("run.sh", [str(cpp_exit_dir / "main.cpp")], workspace, temp_probe_dir)
        self.assertEqual(shortcut_run.returncode, 19)
        self.assertEqual(direct_run.returncode, 19)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after run.sh cpp rc")

        cpp_broken = workspace / "practice" / "cpp broken"
        cpp_broken.mkdir(parents=True)
        (cpp_broken / "main.cpp").write_text("int main( { BROKEN\n", encoding="utf-8")
        compile_error_run = _run_script("run.sh", [str(cpp_broken)], workspace, temp_probe_dir)
        self.assertNotEqual(compile_error_run.returncode, 0)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after run.sh compile error")

    def _verify_run_sh_java_py_sql_cases(self, workspace: Path, temp_probe_dir: Path) -> None:
        mock_bin = workspace / "mock_bin"
        make_stub_executable(
            mock_bin,
            "java",
            "#!/usr/bin/env bash\nprintf 'JAVA:%s|%s\\n' \"$1\" \"${2:-}\"\nexit 0\n",
        )
        java_dir = workspace / "practice" / "자바 실습"
        java_dir.mkdir(parents=True)
        (java_dir / "main.java").write_text("class Main {}\n", encoding="utf-8")
        java_first = _run_script(
            "run.sh", [str(java_dir), "hello"], workspace, temp_probe_dir, extra_bin=mock_bin
        )
        java_second = _run_script(
            "run.sh", [str(java_dir), "hello"], workspace, temp_probe_dir, extra_bin=mock_bin
        )
        self.assertEqual(java_first.returncode, 0)
        self.assertEqual(java_first.stdout, java_second.stdout)
        self.assertIn("main.java|hello", java_first.stdout)

        python_dir = workspace / "practice" / "파이썬 실습"
        python_dir.mkdir(parents=True)
        (python_dir / "main.py").write_text(
            "import sys\nprint('PY:' + ','.join(sys.argv[1:]))\n", encoding="utf-8"
        )
        python_first = _run_script(
            "run.sh", [str(python_dir), "--help", "-v"], workspace, temp_probe_dir
        )
        python_second = _run_script(
            "run.sh", [str(python_dir / "main.py"), "--help", "-v"], workspace, temp_probe_dir
        )
        self.assertEqual(python_first.returncode, 0)
        self.assertEqual(python_first.stdout, "PY:--help,-v\n")
        self.assertEqual(python_first.stdout, python_second.stdout)

        sql_dir = workspace / "practice" / "SQL 실습"
        sql_dir.mkdir(parents=True)
        (sql_dir / "main.sql").write_text("SELECT 42;\n", encoding="utf-8")
        sql_first = _run_script("run.sh", [str(sql_dir)], workspace, temp_probe_dir)
        sql_second = _run_script("run.sh", [str(sql_dir) + "/"], workspace, temp_probe_dir)
        self.assertEqual(sql_first.returncode, 0)
        self.assertEqual(sql_first.stdout, "SELECT 42;\n")
        self.assertEqual(sql_first.stdout, sql_second.stdout)

        empty_dir = workspace / "practice" / "empty_dir"
        empty_dir.mkdir()
        (empty_dir / "README.txt").write_text("not runnable", encoding="utf-8")
        for invalid_args in ([], [""], ["missing_dir"], [str(empty_dir)], [str(empty_dir / "README.txt")]):
            self.assertNotEqual(
                _run_script("run.sh", invalid_args, workspace, temp_probe_dir).returncode, 0
            )
        self.assertEqual(_run_script("run.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
        self.assertEqual(os.listdir(temp_probe_dir), [])

    def _verify_test_sh_cpp_cases(self, workspace: Path, temp_probe_dir: Path) -> None:
        cpp_pass = workspace / "practice" / "한글 C++ 테스트"
        cpp_pass.mkdir(parents=True)
        (cpp_pass / "test.cpp").write_text(
            '#include <cstdio>\nint main() { std::puts("PASS"); return 0; }\n',
            encoding="utf-8",
        )
        first_run = _run_script("test.sh", [str(cpp_pass)], workspace, temp_probe_dir)
        second_run = _run_script("test.sh", [str(cpp_pass) + "/"], workspace, temp_probe_dir)
        self.assertEqual(first_run.returncode, 0, first_run.stderr)
        self.assertEqual(
            (first_run.returncode, first_run.stdout, first_run.stderr),
            (second_run.returncode, second_run.stdout, second_run.stderr),
        )
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after test.sh cpp pass")

        cpp_fail = workspace / "practice" / "cpp fail"
        cpp_fail.mkdir(parents=True)
        (cpp_fail / "test.cpp").write_text("int main() { return 5; }\n", encoding="utf-8")
        self.assertEqual(_run_script("test.sh", [str(cpp_fail)], workspace, temp_probe_dir).returncode, 5)
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after test.sh cpp fail")

        cpp_syntax_error_dir = workspace / "practice" / "cpp syntax err"
        cpp_syntax_error_dir.mkdir(parents=True)
        (cpp_syntax_error_dir / "test.cpp").write_text("syntax error ;;;\n", encoding="utf-8")
        self.assertNotEqual(
            _run_script("test.sh", [str(cpp_syntax_error_dir)], workspace, temp_probe_dir).returncode, 0
        )
        self.assertEqual(os.listdir(temp_probe_dir), [], "TMPDIR leaked after test.sh compile error")

    def _verify_test_sh_java_sql_cases(self, workspace: Path, temp_probe_dir: Path) -> None:
        mock_bin = workspace / "mock_bin"
        make_stub_executable(
            mock_bin,
            "java",
            "#!/usr/bin/env bash\nprintf 'JTEST:%s\\n' \"$1\"\nexit 0\n",
        )
        java_dir = workspace / "practice" / "자바 테스트"
        java_dir.mkdir(parents=True)
        (java_dir / "test.java").write_text("class Test {}\n", encoding="utf-8")
        java_first = _run_script(
            "test.sh", [str(java_dir)], workspace, temp_probe_dir, extra_bin=mock_bin
        )
        java_second = _run_script(
            "test.sh", [str(java_dir)], workspace, temp_probe_dir, extra_bin=mock_bin
        )
        self.assertEqual(java_first.returncode, 0)
        self.assertEqual(java_first.stdout, java_second.stdout)

        sql_ok = workspace / "practice" / "SQL 테스트"
        sql_ok.mkdir(parents=True)
        (sql_ok / "test.sql").write_text("explain select 1;\n", encoding="utf-8")
        sql_first = _run_script("test.sh", [str(sql_ok)], workspace, temp_probe_dir)
        sql_second = _run_script("test.sh", [str(sql_ok) + "/"], workspace, temp_probe_dir)
        self.assertEqual(sql_first.returncode, 0)
        self.assertEqual(sql_first.stdout, sql_second.stdout)
        self.assertNotIn("//test.sql", sql_second.stdout)

        sql_bad = workspace / "practice" / "SQL 실패"
        sql_bad.mkdir(parents=True)
        (sql_bad / "test.sql").write_text("-- empty comment only\n", encoding="utf-8")
        sql_failed = _run_script("test.sh", [str(sql_bad)], workspace, temp_probe_dir)
        self.assertNotEqual(sql_failed.returncode, 0)
        self.assertNotEqual(sql_failed.stderr.strip(), "")

        for invalid_args in ([], [""], ["missing_xyz"], [str(sql_ok), "extra"]):
            self.assertNotEqual(
                _run_script("test.sh", invalid_args, workspace, temp_probe_dir).returncode, 0
            )
        self.assertEqual(_run_script("test.sh", ["--help"], workspace, temp_probe_dir).returncode, 0)
        self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_test_sh_at_argfile_guard_jep330(self) -> None:  # ---- 3
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            mock_bin = workspace / "mock_bin"
            make_stub_executable(
                mock_bin,
                "java",
                "#!/usr/bin/env bash\nprintf 'JARG:%s\\n' \"$1\"\nexit 0\n",
            )
            (workspace / "@evil.java").write_text("class Evil {}\n", encoding="utf-8")

            for script_name in ("test.sh", "run.sh"):
                for target_arg in ("@evil.java", "./@evil.java"):
                    result = _run_script(
                        script_name, [target_arg], workspace, temp_probe_dir, extra_bin=mock_bin
                    )
                    self.assertEqual(result.returncode, 0, f"{script_name} {target_arg}: {result.stderr}")
                    self.assertEqual(
                        result.stdout,
                        "JARG:./@evil.java\n",
                        f"{script_name} failed to prefix ./ for {target_arg}",
                    )
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_test_sh_sql_block_comments_and_grep_options_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            sql_samples = (
                ("block_single", "/* SELECT 1; */\n", 1),
                ("block_nested", "/* outer /* inner */ SELECT 1; */\n", 1),
                ("block_multiline", "/*\nSELECT 1;\nINSERT INTO t VALUES (1);\n*/\n", 1),
                ("block_then_valid", "/* header comment */\nSELECT 1;\n", 0),
                ("inline_block_separator", "SELECT/*c*/1;\n", 0),
                ("word_boundary_suffix", "SELECTOR 1;\n", 1),
                ("word_boundary_prefix", "UNSELECTED 1;\n", 1),
                ("word_boundary_underscore", "MY_SELECT_COL = 1;\n", 1),
                ("valid_plain", "SELECT 1;\n", 0),
            )
            invert_env = (("GREP_OPTIONS", "-v"),)
            for label, sql_body, expected_code in sql_samples:
                kata_dir = workspace / "practice" / label
                kata_dir.mkdir(parents=True)
                (kata_dir / "test.sql").write_text(sql_body, encoding="utf-8")
                normal_run = _run_script("test.sh", [str(kata_dir)], workspace, temp_probe_dir)
                inverted_run = _run_script(
                    "test.sh", [str(kata_dir)], workspace, temp_probe_dir, extra_env=invert_env
                )
                self.assertEqual(normal_run.returncode, expected_code, f"{label}: {normal_run.stdout}")
                self.assertEqual(
                    inverted_run.returncode, expected_code, f"{label} under GREP_OPTIONS=-v"
                )
                if expected_code == 0:
                    self.assertIn("SQL test verified:", normal_run.stdout)
                    self.assertEqual(normal_run.stdout, inverted_run.stdout)
                else:
                    self.assertIn("SQL test failed:", normal_run.stderr)
                    self.assertIn("SQL test failed:", inverted_run.stderr)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_test_sh_sql_all_eleven_keywords_quotes_and_unreadable_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            self._assert_sql_all_eleven_keywords_accepted(workspace, temp_probe_dir)
            self._assert_sql_single_quote_state_machine(workspace, temp_probe_dir)
            self._assert_sql_unreadable_file_rejected(workspace, temp_probe_dir)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_sql_all_eleven_keywords_accepted(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        isolated_keyword_samples = (
            ("kw_select", "SELECT 1;\n"),
            ("kw_with", "WITH cte AS (1);\n"),
            ("kw_create", "CREATE TABLE t (a INT);\n"),
            ("kw_insert", "INSERT INTO t DEFAULT;\n"),
            ("kw_update", "UPDATE t SET a = 1;\n"),
            ("kw_delete", "DELETE FROM t;\n"),
            ("kw_alter", "ALTER TABLE t RENAME TO t2;\n"),
            ("kw_drop", "DROP TABLE t;\n"),
            ("kw_explain", "EXPLAIN QUERY PLAN;\n"),
            ("kw_pragma", "PRAGMA foreign_keys = ON;\n"),
            ("kw_values", "VALUES (1);\n"),
            ("kw_pragma_lower", "pragma foreign_keys = on;\n"),
            ("kw_delete_lower", "delete from t;\n"),
        )
        for label, sql_body in isolated_keyword_samples:
            kata_dir = workspace / "practice" / label
            kata_dir.mkdir(parents=True)
            (kata_dir / "test.sql").write_text(sql_body, encoding="utf-8")
            result = _run_script("test.sh", [str(kata_dir)], workspace, temp_probe_dir)
            self.assertEqual(result.returncode, 0, f"{label} rejected: {result.stderr}")
            self.assertIn("SQL test verified:", result.stdout)

    def _assert_sql_single_quote_state_machine(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        quote_samples = (
            ("quote_dash_comment", "'a -- b' SELECT 1;\n", 0),
            ("quote_block_comment", "'a /* b' SELECT 1;\n", 0),
            ("quote_escaped_pair", "'it''s /* still str' SELECT 1;\n", 0),
            ("quote_closed_dash", "'closed' -- SELECT 1;\n", 1),
            ("quote_closed_block", "'closed' /* SELECT 1; */\n", 1),
        )
        for label, sql_body, expected_code in quote_samples:
            kata_dir = workspace / "practice" / label
            kata_dir.mkdir(parents=True)
            (kata_dir / "test.sql").write_text(sql_body, encoding="utf-8")
            result = _run_script("test.sh", [str(kata_dir)], workspace, temp_probe_dir)
            self.assertEqual(result.returncode, expected_code, f"{label}: {result.stdout}{result.stderr}")

    def _assert_sql_unreadable_file_rejected(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        locked_kata = workspace / "practice" / "sql_unreadable"
        locked_kata.mkdir(parents=True)
        locked_sql = locked_kata / "test.sql"
        locked_sql.write_text("SELECT 1;\n", encoding="utf-8")
        locked_sql.chmod(0o000)
        try:
            result = _run_script("test.sh", [str(locked_kata)], workspace, temp_probe_dir)
            self.assertEqual(result.returncode, 1)
            self.assertIn("권한 오류", result.stderr)
            self.assertNotIn("SQL test failed:", result.stderr)
        finally:
            locked_sql.chmod(0o644)

    def test_python_no_pycache_missing_tmpdir_and_extra_flag_args(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            self._assert_python_no_pycache_contract(workspace, temp_probe_dir)
            self._assert_native_missing_tmpdir_rejected(workspace, temp_probe_dir)
            self._assert_all_scripts_reject_extra_help_version_args(workspace, temp_probe_dir)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_python_no_pycache_contract(self, workspace: Path, temp_probe_dir: Path) -> None:
        for script_name, entry_name in (("run.sh", "main.py"), ("test.sh", "test.py")):
            kata_dir = workspace / "practice" / f"py_no_cache_{entry_name}"
            kata_dir.mkdir(parents=True)
            (kata_dir / "helper_mod.py").write_text("VALUE = 7\n", encoding="utf-8")
            (kata_dir / entry_name).write_text(
                "import sys, helper_mod\n"
                "assert helper_mod.VALUE == 7\n"
                "assert sys.dont_write_bytecode is True\n",
                encoding="utf-8",
            )
            result = _run_script(script_name, [str(kata_dir)], workspace, temp_probe_dir)
            self.assertEqual(result.returncode, 0, f"{script_name}: {result.stderr}")
            self.assertFalse((kata_dir / "__pycache__").exists(), f"{script_name} created __pycache__")

    def _assert_native_missing_tmpdir_rejected(self, workspace: Path, temp_probe_dir: Path) -> None:
        kata_dir = workspace / "practice" / "cpp_missing_tmp"
        kata_dir.mkdir(parents=True)
        (kata_dir / "main.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
        (kata_dir / "test.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
        missing_temp_dir = str(workspace / "missing_native_tmp")
        context = ExecutionContext(workspace, temp_probe_dir, custom_tmpdir=missing_temp_dir)
        for script_name in ("run.sh", "test.sh"):
            result = run_track_script(script_name, [str(kata_dir)], context)
            self.assertEqual(result.returncode, 1, f"{script_name} accepted missing TMPDIR")
            self.assertIn("임시 디렉터리 오류", result.stderr)

    def _assert_all_scripts_reject_extra_help_version_args(
        self, workspace: Path, temp_probe_dir: Path
    ) -> None:
        for script_name in SCRIPT_NAMES:
            for extra_args in (
                ["-h", "extra"],
                ["--help", "extra"],
                ["-V", "extra"],
                ["--version", "extra"],
            ):
                result = _run_script(script_name, extra_args, workspace, temp_probe_dir)
                self.assertEqual(
                    result.returncode, 2, f"{script_name} {extra_args} must exit 2"
                )
                self.assertEqual(result.stdout, "", f"{script_name} {extra_args} leaked stdout")
                self.assertNotEqual(result.stderr.strip(), "")

    def test_run_and_test_sh_typescript_and_javascript_support(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            mock_bin = workspace / "mock_bin"
            make_stub_executable(
                mock_bin,
                "tsx",
                "#!/usr/bin/env bash\nprintf 'TSX:%s|%s\\n' \"$1\" \"${2:-}\"\nexit 0\n",
            )
            make_stub_executable(
                mock_bin,
                "node",
                "#!/usr/bin/env bash\nshift\nprintf 'NODE:%s|%s\\n' \"$1\" \"${2:-}\"\nexit 0\n",
            )
            ts_kata = workspace / "practice" / "ts_kata"
            ts_kata.mkdir(parents=True)
            (ts_kata / "main.ts").write_text("console.log('ts');\n", encoding="utf-8")
            (ts_kata / "test.ts").write_text("console.log('ts test');\n", encoding="utf-8")
            js_kata = workspace / "practice" / "js_kata"
            js_kata.mkdir(parents=True)
            (js_kata / "main.js").write_text("console.log('js');\n", encoding="utf-8")
            (js_kata / "test.js").write_text("console.log('js test');\n", encoding="utf-8")

            ts_run = _run_script("run.sh", [str(ts_kata), "payload"], workspace, temp_probe_dir, extra_bin=mock_bin)
            ts_test = _run_script("test.sh", [str(ts_kata)], workspace, temp_probe_dir, extra_bin=mock_bin)
            js_run = _run_script("run.sh", [str(js_kata), "payload"], workspace, temp_probe_dir, extra_bin=mock_bin)
            js_test = _run_script("test.sh", [str(js_kata)], workspace, temp_probe_dir, extra_bin=mock_bin)

            self.assertEqual(ts_run.returncode, 0, ts_run.stderr)
            self.assertIn("TSX:", ts_run.stdout)
            self.assertIn("main.ts|payload", ts_run.stdout)
            self.assertEqual(ts_test.returncode, 0, ts_test.stderr)
            self.assertIn("test.ts|", ts_test.stdout)
            self.assertEqual(js_run.returncode, 0, js_run.stderr)
            self.assertIn("NODE:", js_run.stdout)
            self.assertIn("main.js|payload", js_run.stdout)
            self.assertEqual(js_test.returncode, 0, js_test.stderr)
            self.assertIn("test.js|", js_test.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_run_and_test_sh_bash_support_and_cli_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            bash_kata = workspace / "practice" / "배시 실습"
            bash_kata.mkdir(parents=True)
            (bash_kata / "main.sh").write_text(
                '#!/usr/bin/env bash\nprintf "SH:%s\\n" "${1:-none}"\nexit 0\n', encoding="utf-8"
            )
            (bash_kata / "test.sh").write_text(
                '#!/usr/bin/env bash\nprintf "SH_TEST_OK\\n"\nexit 0\n', encoding="utf-8"
            )
            run_dir = _run_script("run.sh", [str(bash_kata), "hello"], workspace, temp_probe_dir)
            run_file = _run_script(
                "run.sh", [str(bash_kata / "main.sh"), "hello"], workspace, temp_probe_dir
            )
            self.assertEqual(run_dir.returncode, 0, run_dir.stderr)
            self.assertEqual(run_dir.stdout, "SH:hello\n")
            self.assertEqual((run_dir.returncode, run_dir.stdout), (run_file.returncode, run_file.stdout))

            test_dir = _run_script("test.sh", [str(bash_kata)], workspace, temp_probe_dir)
            test_file = _run_script("test.sh", [str(bash_kata / "test.sh")], workspace, temp_probe_dir)
            self.assertEqual(test_dir.returncode, 0, test_dir.stderr)
            self.assertEqual(test_dir.stdout, "SH_TEST_OK\n")
            self.assertEqual((test_dir.returncode, test_dir.stdout), (test_file.returncode, test_file.stdout))

            for script_name in SCRIPT_NAMES:
                version_run = _run_script(script_name, ["--version"], workspace, temp_probe_dir)
                short_version_run = _run_script(script_name, ["-V"], workspace, temp_probe_dir)
                unknown = _run_script(
                    script_name, ["--cli-audit-nonexistent-flag-9f8e7d"], workspace, temp_probe_dir
                )
                self.assertEqual(version_run.returncode, 0, script_name)
                self.assertEqual(version_run.stdout, f"{script_name} 2.0.0\n")
                self.assertEqual(short_version_run.stdout, version_run.stdout)
                self.assertEqual(unknown.returncode, 2, f"{script_name} must exit 2 on unknown flag")
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def test_run_sh_cpp_java_py_sql_and_zero_temp_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            self._verify_run_sh_cpp_cases(workspace, temp_probe_dir)
            self._verify_run_sh_java_py_sql_cases(workspace, temp_probe_dir)

    def test_test_sh_cpp_java_py_sql_and_zero_temp_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            self._verify_test_sh_cpp_cases(workspace, temp_probe_dir)
            self._verify_test_sh_java_sql_cases(workspace, temp_probe_dir)


if __name__ == "__main__":
    sys.exit(unittest.main())

# ======== 노트 ========
# 1 12종 비동치 변이 생존 사각지대 회귀 보강
#   설명: .skeleton 0111/0444·읽기전용 카타·.DS_Store·0755 실행비트·누락 TMPDIR·SQL 단일따옴표/11키워드/읽기불가·locate/snippets grep rc=2·snippets 값 누락·help -h/-V 초과 인자를 실제 행위 회귀 테스트로 고정해 실스위트 변이 살상률을 100%로 끌어올린다.
#   관련: Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4, ISTQB CTFL v4.0.1 §4.3, 『유닛 테스팅 단위 테스트』 Ch.4
#   개념: 실스위트 변이 살상, 경계값·권한·파서 계약 검증
# 2 CWE-59 워크스페이스 탈출·조상 심링크 회귀 검증
#   설명: 상대 조상 심링크, 단축 경로 조상 심링크, 절대 경로 조상 심링크, ../ 트래버설, 형제 접두사 충돌, 워크스페이스 내부 심링크 경유 등 모든 탈출 벡터를 rc=1로 차단하고 외부 파일 무변경을 단언한다.
#   관련: MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html), ISO/IEC 25010:2023 Security, 『소프트웨어 아키텍처 The Hard Parts』
#   개념: 물리 경로 격리(Confinement), 조상 심링크 회귀 테스트
# 3 OpenJDK JEP 330 @argfile 주입 방어 회귀 검증
#   설명: @evil.java 및 ./@evil.java 입력 시 test.sh·run.sh 모두 ./@evil.java로 정규화해 java 런처의 @argfile 확장을 차단함을 검증한다.
#   관련: OpenJDK JEP 330 (https://openjdk.org/jeps/330), Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015), 『유닛 테스팅 단위 테스트』 Ch.4
#   개념: 인자 주입 방어, 변이 살상 회귀 테스트
