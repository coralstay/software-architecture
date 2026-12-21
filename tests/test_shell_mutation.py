# ---
# title: tests/test_shell_mutation.py
# description: scripts/*.sh 6종의 순환 프로브 없는 실제 행위 테스트 스위트 기반 52종 비동치 변이 살상 검증
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 test_shell_mutation.py는 1:1 사설 _probe_* 함수를 사용해 실제 행위 테스트 스위트의
#   45.45%(10/22) 변이 살상률 사각지대(12종 생존 변이체)를 은폐하는 순환 검증 결함이 있었다.
#   이를 제거하고 스레드 격리 섀도 scripts/ 디렉터리 오버라이드로 실제 행위 테스트 스위트
#   (test_scripts_idempotency, test_concurrency_and_signals)를 직접 병렬 실행해
#   52종 비동치 변이체 전수 살상(100%)을 영구 검증한다.
#   참고: Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015),
#   ISO/IEC/IEEE 29119-4, ISTQB CTFL v4.0.1 §4.3, 『유닛 테스팅 단위 테스트』 Ch.4,
#   『리팩터링 2판』 Ch.6·Ch.7(Extract Module, Extract Class),
#   『소프트웨어 아키텍처 The Hard Parts』 Ch.2(Connascence),
#   『읽기 쉬운 코드』 Ch.2–3, 『Code Complete 2』 Ch.8·11, 『실용주의 프로그래머』 Ch.8,
#   OpenJDK JEP 330 (https://openjdk.org/jeps/330),
#   NIST SP 800-218 SSDF RV.1 (https://csrc.nist.gov/pubs/sp/800/218/final),
#   ISO/IEC 25010:2023 Maintainability/Security, MITRE CWE-59/CWE-367,
#   POSIX.1-2024 `set -e`/trap/cd(1) CDPATH/Ch.12.2 (https://pubs.opengroup.org/onlinepubs/9799919799/), no-color.org.
# [동작] 준비: 각 스크립트별 실제 행위 테스트 스위트를 원본 scripts/*.sh 기준선에서 전수 통과 확인 →
#   실행: 변이체별 독립 섀도 scripts/ 디렉터리에 단일 비동치 정규식 변이 적용 후 ContextVar 기반
#   override_scripts_dir로 실제 행위 테스트 스위트를 병렬 failfast 실행(reset 18종·run/test 20종·
#   locate/snippets/help 14종, 총 52종) →
#   단언: 원본 기준선 100% 통과 및 사설 프로브 0개·실제 행위 스위트 변이 살상률 100%(생존자 0건) 검증
# [확인] python3 -B -m unittest, /usr/bin/python3 -B -m unittest, pytest, arch-fitness.py --strict, source-header lint --strict ., ruff check 통과
# [한계] 주석·단순 문구가 아닌 핵심 실행·보안·권한·파서·위생·CLI 계약 52개 비동치 변이체를 실제 행위 스위트로 검증하며, C++/SIGTERM 변이만 컴파일 경로에 도달한다.
"""Non-circular real-suite mutation testing for all six canonical track scripts."""

from __future__ import annotations

import concurrent.futures
import re
import shutil
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

try:
    from tests._script_test_harness import (
        SCRIPT_NAMES,
        SCRIPTS_DIR,
        override_scripts_dir,
    )
except ModuleNotFoundError:
    from _script_test_harness import (  # type: ignore[no-redef]
        SCRIPT_NAMES,
        SCRIPTS_DIR,
        override_scripts_dir,
    )


MAX_MUTATION_WORKERS = 6


@dataclass(frozen=True)
class ShellMutantSpec:
    """Semantic regex-based non-equivalent shell mutant evaluated by the real suite."""  # ---- 1

    mutant_id: str
    script_name: str
    pattern: str
    replacement: str
    replace_all: bool = False


def mutate_code_lines(
    lines: list[str],
    pattern: str,
    replacement: str,
    *,
    replace_all: bool = False,
) -> tuple[list[str], int]:
    """Apply regex mutation to non-comment shell code lines and return match count."""
    compiled = re.compile(pattern)
    mutated_lines: list[str] = []
    match_count = 0
    for line in lines:
        if line.lstrip().startswith("#"):
            mutated_lines.append(line)
            continue
        if (replace_all or match_count == 0) and compiled.search(line):
            updated_line = compiled.sub(replacement, line, count=0 if replace_all else 1)
            mutated_lines.append(updated_line)
            match_count += 1
        else:
            mutated_lines.append(line)
    return mutated_lines, match_count


def load_real_behavioral_suite(target_names: tuple[str, ...]) -> unittest.TestSuite:
    """Load real behavioral unittest targets without private circular probes."""  # ---- 2
    loader = unittest.defaultTestLoader
    suite = unittest.TestSuite()
    prefix = f"{__package__}." if __package__ else ""
    for target_name in target_names:
        suite.addTests(loader.loadTestsFromName(f"{prefix}{target_name}"))
    return suite


def run_real_behavioral_suite(
    target_names: tuple[str, ...],
    *,
    failfast: bool,
) -> unittest.TestResult:
    """Execute the loaded real behavioral test suite and return its TestResult."""
    suite = load_real_behavioral_suite(target_names)
    result = unittest.TestResult()
    result.failfast = failfast
    suite.run(result)
    return result


def assert_real_suite_kills_mutants(
    test_case: unittest.TestCase,
    mutants: tuple[ShellMutantSpec, ...],
) -> None:
    """Verify baseline real suites pass on original scripts and kill 100% of mutants."""
    unique_scripts = tuple(dict.fromkeys(mutant.script_name for mutant in mutants))
    for script_name in unique_scripts:
        baseline = run_real_behavioral_suite(REAL_SUITE_BY_SCRIPT[script_name], failfast=False)
        test_case.assertGreater(baseline.testsRun, 0, f"Zero real tests loaded for {script_name}")
        test_case.assertTrue(
            baseline.wasSuccessful(),
            f"Real baseline suite failed for {script_name}: {baseline.failures} {baseline.errors}",
        )

    worker_count = min(MAX_MUTATION_WORKERS, len(mutants))
    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
        outcomes = list(
            pool.map(lambda spec: _evaluate_mutant_in_shadow(test_case, spec), mutants)
        )
    survivors = [mutant_id for mutant_id, killed in outcomes if not killed]
    test_case.assertEqual(survivors, [], f"Survived non-equivalent mutants: {survivors}")


def _evaluate_mutant_in_shadow(
    test_case: unittest.TestCase,
    mutant_spec: ShellMutantSpec,
) -> tuple[str, bool]:
    original_path = SCRIPTS_DIR / mutant_spec.script_name
    original_text = original_path.read_text(encoding="utf-8")
    mutated_lines, match_count = mutate_code_lines(
        original_text.splitlines(keepends=True),
        mutant_spec.pattern,
        mutant_spec.replacement,
        replace_all=mutant_spec.replace_all,
    )
    mutated_text = "".join(mutated_lines)
    test_case.assertGreater(
        match_count, 0, f"pattern not found in code lines for {mutant_spec.mutant_id}"
    )
    test_case.assertNotEqual(
        mutated_text, original_text, f"no-op mutant detected for {mutant_spec.mutant_id}"
    )

    target_names = REAL_SUITE_BY_SCRIPT[mutant_spec.script_name]
    with tempfile.TemporaryDirectory() as shadow_root:
        shadow_scripts_dir = Path(shadow_root) / "scripts"
        shadow_scripts_dir.mkdir()
        for script_name in SCRIPT_NAMES:
            shutil.copy2(SCRIPTS_DIR / script_name, shadow_scripts_dir / script_name)
        shadow_target = shadow_scripts_dir / mutant_spec.script_name
        shadow_target.write_text(mutated_text, encoding="utf-8")
        shadow_target.chmod(0o755)
        with override_scripts_dir(shadow_scripts_dir):
            outcome = run_real_behavioral_suite(target_names, failfast=True)
    return mutant_spec.mutant_id, not outcome.wasSuccessful()


REAL_SUITE_BY_SCRIPT: dict[str, tuple[str, ...]] = {
    "reset.sh": (
        "test_scripts_idempotency.TestResetRegressionAndConfinement.test_reset_sh_permissions_ds_store_exec_bit_and_missing_tmpdir",
        "test_scripts_idempotency.TestResetRegressionAndConfinement.test_reset_sh_rejects_symlink_target_path_cwe59",
        "test_scripts_idempotency.TestResetRegressionAndConfinement.test_reset_sh_special_paths_symlinks_and_errors",
        "test_scripts_idempotency.TestResetRegressionAndConfinement.test_reset_sh_blocks_workspace_escape_and_ancestor_symlinks_cwe59",
        "test_concurrency_and_signals.TestFaultInjectionAndSignalChaos.test_reset_sh_blocks_skeleton_symlinks_and_readonly_dir_zero_leaks",
        "test_concurrency_and_signals.TestFaultInjectionAndSignalChaos.test_reset_sh_recursive_mv_failure_propagates_error_without_false_success",
        "test_concurrency_and_signals.TestFaultInjectionAndSignalChaos.test_reset_sh_recursive_chmod_000_zero_temp_leaks_across_shells",
        "test_concurrency_and_signals.TestFaultInjectionAndSignalChaos.test_reset_sh_cdpath_cwe59_confinement_across_shells",
    ),
    "run.sh": (
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_test_sh_at_argfile_guard_jep330",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_python_no_pycache_missing_tmpdir_and_extra_flag_args",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_run_and_test_sh_typescript_and_javascript_support",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_run_and_test_sh_bash_support_and_cli_contracts",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_run_sh_cpp_java_py_sql_and_zero_temp_leaks",
        "test_concurrency_and_signals.TestFaultInjectionAndSignalChaos.test_sigterm_during_cpp_run_and_test_zero_leaks_and_orphans",
    ),
    "test.sh": (
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_test_sh_sql_block_comments_and_grep_options_hygiene",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_test_sh_sql_all_eleven_keywords_quotes_and_unreadable_file",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_test_sh_at_argfile_guard_jep330",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_python_no_pycache_missing_tmpdir_and_extra_flag_args",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_run_and_test_sh_typescript_and_javascript_support",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_run_and_test_sh_bash_support_and_cli_contracts",
        "test_scripts_idempotency.TestRunAndTestScriptsRegression.test_test_sh_cpp_java_py_sql_and_zero_temp_leaks",
    ),
    "locate.sh": (
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_locate_and_snippets_binary_fixed_string_and_grep_error_rc2",
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_locate_and_snippets_no_color_grep_options_and_track_root",
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_locate_sh_missing_dirs_and_edge_cases",
    ),
    "snippets.sh": (
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_locate_and_snippets_binary_fixed_string_and_grep_error_rc2",
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_locate_and_snippets_no_color_grep_options_and_track_root",
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_snippets_sh_missing_option_value_and_flag_like_values",
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_snippets_sh_fallback_and_doctree_delegation",
    ),
    "help.sh": (
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_help_sh_rejects_extra_args_and_invalid_flags",
        "test_scripts_idempotency.TestHelpLocateSnippetsRegression.test_help_sh_idempotency_and_flags",
    ),
}


class TestResetMutationKilling(unittest.TestCase):
    """Real-suite mutation testing for reset.sh atomicity, permissions, cleanup, and CWE-59."""

    def test_reset_mutants_all_killed_by_real_suite(self) -> None:
        mutants = (
            ShellMutantSpec("M01", "reset.sh", r'\[ -L "\$\{?[A-Za-z_]*skeleton[A-Za-z_]*\}?" \]', "false"),
            ShellMutantSpec("M02", "reset.sh", r'\[ -L "\$\{?[A-Za-z_]*source[A-Za-z_]*\}?" \]', "false"),
            ShellMutantSpec("M03", "reset.sh", r"\| 8#600", "| 8#400"),
            ShellMutantSpec(
                "M04",
                "reset.sh",
                r"perl -e '[^']+' --|mv -[Th]f --",
                "mv -f --",
                replace_all=True,
            ),
            ShellMutantSpec("M05", "reset.sh", r'rm -f -- "\$temp_file"', "true"),
            ShellMutantSpec("M17", "reset.sh", r"\*\)\s+return\s+1\s+;;", "*) return 0 ;;"),
            ShellMutantSpec("M23", "reset.sh", r'if \[ -L "\$current_probe" \]; then', "if false; then"),
            ShellMutantSpec(
                "M24",
                "reset.sh",
                r'!\s+is_within_track_root\s+"[^"]+"\s+"[^"]+"',
                "false",
                replace_all=True,
            ),
            ShellMutantSpec("M_R_SKEL_PERM_R", "reset.sh", r'\[ ! -r "\$skeleton_dir" \]', "false"),
            ShellMutantSpec("M_R_SKEL_PERM_X", "reset.sh", r'\[ ! -x "\$skeleton_dir" \]', "false"),
            ShellMutantSpec("M_R_RO_KATA", "reset.sh", r'\[ ! -w "\$kata_dir" \]', "false"),
            ShellMutantSpec(
                "M_R_DS_STORE",
                "reset.sh",
                r'\[ "\$base_name" = "\.DS_Store" \] && continue',
                "false",
                replace_all=True,
            ),
            ShellMutantSpec("M_R_EXEC_BIT", "reset.sh", r"& 8#755", "& 8#644"),
            ShellMutantSpec("M_R_TMPDIR", "reset.sh", r'if \[ ! -d "\$candidate_root" \]; then', "if false; then"),
            ShellMutantSpec(
                "M_R_REC_ERREXIT",
                "reset.sh",
                r'if ! atomic_replace_file "\$temp_file" "\$destination_file"; then',
                'atomic_replace_file "$temp_file" "$destination_file" || true; if false; then',
            ),
            ShellMutantSpec(
                "M_R_EXTRA_HELP",
                "reset.sh",
                r'if \[ "\$#" -ne 1 \]; then',
                "if false; then",
                replace_all=True,
            ),
            ShellMutantSpec(
                "M_R_REC_FIND_CLEANUP",
                "reset.sh",
                r'rm -f -- "\$find_raw_file" "\$recursive_list_file"',
                "true",
            ),
            ShellMutantSpec(
                "M_R_REC_LIST_CLEANUP",
                "reset.sh",
                r'rm -f -- "\$recursive_list_file"',
                "true",
            ),
        )
        assert_real_suite_kills_mutants(self, mutants)


class TestExecutionMutationKilling(unittest.TestCase):
    """Real-suite mutation testing for run.sh and test.sh runtime cleanup, SQL, and dispatch."""

    def test_run_and_test_mutants_all_killed_by_real_suite(self) -> None:
        mutants = (
            ShellMutantSpec("M06", "run.sh", r"\btrap\s+(?:'[^']+'|\"[^\"]+\"|[^-\s]\S*)\s+EXIT\b", "true"),
            ShellMutantSpec("M07", "run.sh", r"\btrap\s+(?:'[^']+'|\"[^\"]+\"|[^-\s]\S*)\s+TERM\b", "true"),
            ShellMutantSpec("M08", "run.sh", r"\bpython3\s+-B\b", "python3"),
            ShellMutantSpec("M09", "run.sh", r"-\*\|@\*\)", "-*)"),
            ShellMutantSpec("M10", "test.sh", r"\btrap\s+(?:'[^']+'|\"[^\"]+\"|[^-\s]\S*)\s+EXIT\b", "true"),
            ShellMutantSpec("M11", "test.sh", r"\bpython3\s+-B\b", "python3"),
            ShellMutantSpec("M12", "test.sh", r'if \(pair == "/\*"\)\s*\{', "if (0) {"),
            ShellMutantSpec("M20", "run.sh", r"\*\.sh\)", "*.never_sh)"),
            ShellMutantSpec("M21", "test.sh", r"\*\.sh\)", "*.never_sh)"),
            ShellMutantSpec("M22", "run.sh", r"-V\|--version\)", "--never-version)"),
            ShellMutantSpec("M25", "test.sh", r"\bunset GREP_OPTIONS\b", "true"),
            ShellMutantSpec("M26", "run.sh", r"\*\.ts\|\*\.mts\|\*\.cts\)", "*.never_ts)"),
            ShellMutantSpec("M27", "test.sh", r"\*\.ts\|\*\.mts\|\*\.cts\)", "*.never_ts)"),
            ShellMutantSpec("M32", "test.sh", r"-\*\|@\*\)", "-*)"),
            ShellMutantSpec(
                "M33",
                "test.sh",
                r"\(\^\|\[\^\[:alnum:\]_\]\)\(([^)]+)\)\(\[\^\[:alnum:\]_\]\|\$\)",
                r"(\1)",
            ),
            ShellMutantSpec(
                "M34",
                "test.sh",
                r'cleaned = cleaned " "',
                'cleaned = cleaned ""',
                replace_all=True,
            ),
            ShellMutantSpec(
                "M_T_SQL_QUOTE",
                "test.sh",
                r'if \(current_char == "\\047"\)\s*\{',
                "if (0) {",
                replace_all=True,
            ),
            ShellMutantSpec("M_T_SQL_ALLKW", "test.sh", r"\|PRAGMA\|VALUES", ""),
            ShellMutantSpec("M_T_SQL_PERM", "test.sh", r'if \[ ! -r "\$source_file" \]; then', "if false; then"),
            ShellMutantSpec("M_T_TMPDIR", "test.sh", r'if \[ ! -d "\$candidate_root" \]; then', "if false; then"),
        )
        assert_real_suite_kills_mutants(self, mutants)


class TestSearchAndCliMutationKilling(unittest.TestCase):
    """Real-suite mutation testing for locate.sh, snippets.sh, and help.sh contracts."""

    def test_search_and_help_mutants_all_killed_by_real_suite(self) -> None:
        mutants = (
            ShellMutantSpec("M13", "locate.sh", r"\bgrep\s+-rnFI\b", "grep -rnF"),
            ShellMutantSpec("M14", "locate.sh", r"\bgrep\s+-rnFI\b", "grep -rnI"),
            ShellMutantSpec("M15", "snippets.sh", r"\bgrep\s+-rnFI\b", "grep -rnF"),
            ShellMutantSpec("M16", "help.sh", r"\b(exit|return)\s+2\b", r"\g<1> 0", replace_all=True),
            ShellMutantSpec("M18", "locate.sh", r"^\s*-\*\)\s*$", "    --never-match-flag)"),
            ShellMutantSpec("M19", "snippets.sh", r"^\s*-\*\)\s*$", "    --never-match-flag)"),
            ShellMutantSpec("M28", "locate.sh", r"\bunset GREP_OPTIONS\b", "true"),
            ShellMutantSpec("M29", "snippets.sh", r"\bunset GREP_OPTIONS\b", "true"),
            ShellMutantSpec("M30", "locate.sh", r"--color=never", "--color=always"),
            ShellMutantSpec("M31", "locate.sh", r"\$\{FREERIDE_TRACK_ROOT:-\}", ""),
            ShellMutantSpec("M_L_GREP_RC2", "locate.sh", r'if \[ "\$grep_exit_code" -gt 1 \]; then', "if false; then"),
            ShellMutantSpec("M_S_GREP_RC2", "snippets.sh", r'if \[ "\$grep_exit_code" -gt 1 \]; then', "if false; then"),
            ShellMutantSpec(
                "M_S_MISSING_VAL",
                "snippets.sh",
                r'if option_requires_value "\$arg_token"; then',
                "if false; then",
            ),
            ShellMutantSpec("M_H_EXTRA_ARG", "help.sh", r'if \[ "\$#" -eq 1 \]; then', 'if [ "$#" -ge 1 ]; then'),
        )
        assert_real_suite_kills_mutants(self, mutants)


if __name__ == "__main__":
    unittest.main()

# ======== 노트 ========
# 1 의미 기반 정규식 변이 명세(ShellMutantSpec)
#   설명: 내부 셸 핸들러명·변수명 리터럴 대신 POSIX 행위 토큰과 핵심 보안·권한·파서 가드를 정규식으로 변이해 이름 결합(Connascence of Name)을 해소한다.
#   관련: 『소프트웨어 아키텍처 The Hard Parts』 Ch.2(Connascence), 『리팩터링 2판』 Ch.7
#   개념: 비결합 변이 명세, 행위 중심 검증
# 2 비순환 실제 행위 테스트 스위트 기반 병렬 변이 살상 엔진
#   설명: 1:1 사설 _probe_* 호출을 완전 폐기하고 ContextVar 기반 스레드 격리 섀도 scripts/ 디렉터리 오버라이드로 실제 unittest 행위 테스트 스위트를 실행해 변이 살상률의 진실성을 보장한다.
#   관련: Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4, ISTQB CTFL v4.0.1 §4.3, 『유닛 테스팅 단위 테스트』 Ch.4
#   개념: 비순환 변이 테스트(Non-Circular Mutation Testing), 실스위트 검증
