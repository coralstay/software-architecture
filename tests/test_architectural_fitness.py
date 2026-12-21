# ---
# title: tests/test_architectural_fitness.py
# description: Neal Ford 진화적 아키텍처 피트니스 함수 게이트(arch-fitness.py --strict 위임 · 파라미터 객체 · cli-audit · source-header · 트랙 매니페스트)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 자체 작성 AST 피트니스 검사는 FF-06(모듈 import 수<=15 · 팬아웃 Ce<=12), McCabe CC, Python FF-05,
#   FF-07(Py3.9 호환), 루트 source-header lint --strict ., doctree scaffold --check SSOT 드리프트,
#   readonly 대문자 셸 상수, PEP 257 독스트링 검증을 누락했다.
#   이를 arch-fitness.py --strict 위임, ShellVariableAuditRule 파라미터 객체, doctree/source-header/ruff 게이트로 근본 해소한다.
#   참고: 『Building Evolutionary Architectures 2nd Ed.』(Neal Ford 외, https://nealford.com),
#   『소프트웨어 아키텍처 The Hard Parts』(Connascence — https://connascence.io/),
#   『리팩터링 2판』(Extract Module, Introduce Parameter Object), 『읽기 쉬운 코드』 Ch.2–3,
#   『Code Complete 2』 Ch.7·8·11, ISO/IEC 25010:2023 Maintainability/Security,
#   POSIX.1-2024 §12.2, PEP 8, PEP 257, clig.dev, Google Shell Style Guide, MITRE CWE-59/CWE-367.
# [동작] 입력: tests/*.py, scripts/*.sh, .doctree-track.yaml, .source-header.json →
#   처리: arch-fitness.py --strict --json(FF-01~FF-07), ShellVariableAuditRule 기반 축약 변수·readonly 상수 감사,
#   bash/zsh 구문·비이식 바시즘 검사, 루트 source-header lint --strict ., cli-audit --strict,
#   doctree scaffold handcrafted . --check, ruff PEP 257 독스트링 게이트 실행 →
#   출력: 전 항목 위반 0건 단언
# [확인] python3 -B -m unittest, /usr/bin/python3 -B -m unittest, pytest, arch-fitness.py --strict, cli-audit --strict, source-header lint --strict ., doctree scaffold handcrafted . --check, ruff check 통과
# [한계] arch-fitness.py·source-header·cli-audit·doctree·ruff 외부 CLI가 존재하지 않는 격리 배포 환경에서는 해당 테스트만 skip한다.
"""Evolutionary architectural fitness gates for scripts, headers, scaffold parity, and tests."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from dataclasses import dataclass
from pathlib import Path

try:
    from tests._script_test_harness import (
        REPO_ROOT,
        SCRIPT_NAMES,
        SCRIPTS_DIR,
        available_shells,
    )
except ModuleNotFoundError:
    from _script_test_harness import (  # type: ignore[no-redef]
        REPO_ROOT,
        SCRIPT_NAMES,
        SCRIPTS_DIR,
        available_shells,
    )


FORBIDDEN_SHELL_ABBREVIATIONS = frozenset(
    {
        "kdir",
        "sdir",
        "skel",
        "rc",
        "src",
        "dest",
        "tmp_dir",
        "tmp_base",
        "out",
        "fn",
        "fp",
        "dlen",
        "elen",
        "excl",
        "tok",
    }
)
REQUIRED_HEADER_CITATIONS = (
    "읽기 쉬운 코드",
    "Code Complete 2",
    "Efficient Linux at the Command Line",
    "POSIX.1-2024",
    "Google Shell Style Guide",
)
REQUIRED_HANDCRAFTED_DIRS = (
    "content_data",
    "contents",
    "practice",
    "scripts",
    "tips",
    ".opensource",
)
REQUIRED_HANDCRAFTED_DOCS = (
    "README.md",
    "PROJECT_STRUCTURE.md",
    "PRACTICE_GUIDE.md",
)


@dataclass(frozen=True)
class ShellVariableAuditRule:
    """Parameter object grouping shell variable extraction patterns and banned names."""  # ---- 1

    assignment_pattern: re.Pattern[str]
    loop_pattern: re.Pattern[str]
    read_pattern: re.Pattern[str]
    forbidden_abbreviations: frozenset[str]


DEFAULT_SHELL_VAR_AUDIT_RULE = ShellVariableAuditRule(
    assignment_pattern=re.compile(r"^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)="),
    loop_pattern=re.compile(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b"),
    read_pattern=re.compile(r"\bread\b[^\n]*?\s+([A-Za-z_][A-Za-z0-9_]*)\s*;"),
    forbidden_abbreviations=FORBIDDEN_SHELL_ABBREVIATIONS,
)


def extract_line_shell_variables(line: str, audit_rule: ShellVariableAuditRule) -> list[str]:
    """Extract shell variable names bound on a single non-comment code line."""
    found: list[str] = []
    assign_match = audit_rule.assignment_pattern.match(line)
    if assign_match:
        found.append(assign_match.group(1))
    found.extend(match.group(1) for match in audit_rule.loop_pattern.finditer(line))
    found.extend(match.group(1) for match in audit_rule.read_pattern.finditer(line))
    return found


def audit_script_variables(script_path: Path, audit_rule: ShellVariableAuditRule) -> list[str]:
    """Return all forbidden-abbreviation findings in a shell script without name coupling."""
    violations: list[str] = []
    for line_no, line in enumerate(script_path.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for var_name in extract_line_shell_variables(line, audit_rule):
            if var_name in audit_rule.forbidden_abbreviations:
                violations.append(f"{script_path.name}:{line_no} uses forbidden '{var_name}'")
    return violations


def _locate_arch_fitness_cli() -> Path | None:
    candidates = (
        Path.home() / "githubs" / "bin" / "arch-fitness",
        Path.home() / "githubs" / "dev-tools" / "engineering-baselines" / "arch-fitness.py",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _locate_doctree_python() -> str | None:
    if sys.version_info >= (3, 11):
        return sys.executable
    candidates = ("/opt/homebrew/bin/python3", shutil.which("python3"))
    for candidate in candidates:
        if not candidate or not os.path.isfile(candidate):
            continue
        version_probe = subprocess.run(
            [candidate, "-B", "-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"],
            capture_output=True,
            check=False,
        )
        if version_probe.returncode == 0:
            return candidate
    return None


def _run_doctree_scaffold_check() -> subprocess.CompletedProcess[str] | None:
    doctree_repo = REPO_ROOT.parent / "doctree"
    binary_candidates = [doctree_repo / ".venv" / "bin" / "doctree"]
    discovered = shutil.which("doctree")
    if discovered:
        binary_candidates.append(Path(discovered))
    for binary_path in binary_candidates:
        if not binary_path.is_file():
            continue
        try:
            check_run = subprocess.run(
                [str(binary_path), "scaffold", "handcrafted", str(REPO_ROOT), "--check"],
                capture_output=True,
                text=True,
                check=False,
            )
            if check_run.returncode not in (126, 127):
                return check_run
        except OSError:
            continue

    doctree_src = doctree_repo / "src"
    python_binary = _locate_doctree_python()
    if not doctree_src.is_dir() or python_binary is None:
        return None
    site_packages = sorted((doctree_repo / ".venv" / "lib").glob("python*/site-packages"))
    python_path_entries = [str(doctree_src), *(str(path) for path in site_packages)]
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.pathsep.join(python_path_entries)
    return subprocess.run(
        [
            python_binary,
            "-B",
            "-m",
            "doctree.doctree_cli.command_dispatcher",
            "scaffold",
            "handcrafted",
            str(REPO_ROOT),
            "--check",
        ],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )


class TestArchitecturalFitness(unittest.TestCase):
    """Neal Ford Evolutionary Architectural Fitness Functions gate."""

    def test_fitness_arch_fitness_strict_passes(self) -> None:  # ---- 2
        arch_fitness_cli = _locate_arch_fitness_cli()
        if arch_fitness_cli is None:
            self.skipTest("arch-fitness.py CLI not installed")
        audit_run = subprocess.run(
            [
                sys.executable,
                "-B",
                str(arch_fitness_cli),
                "--repo-root",
                str(REPO_ROOT),
                "--strict",
                "--json",
                "tests",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            audit_run.returncode,
            0,
            f"arch-fitness.py --strict failed:\n{audit_run.stdout}\n{audit_run.stderr}",
        )
        report = json.loads(audit_run.stdout)
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["summary"]["violations"], 0)
        self.assertGreaterEqual(report["summary"]["files"], 6)

    def test_fitness_no_forbidden_abbreviated_shell_variables(self) -> None:
        violations: list[str] = []
        for script_name in SCRIPT_NAMES:
            violations.extend(
                audit_script_variables(SCRIPTS_DIR / script_name, DEFAULT_SHELL_VAR_AUDIT_RULE)
            )
        self.assertEqual(violations, [], "\n".join(violations))

    def test_fitness_readonly_uppercase_shell_constants(self) -> None:
        for script_name in SCRIPT_NAMES:
            content = (SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
            self.assertIn('readonly SCRIPT_NAME="$0"', content, script_name)
            self.assertIn(f'readonly SCRIPT_VERSION="{script_name} ', content, script_name)
            self.assertNotIn("script_version=", content, f"{script_name} uses mutable lowercase constant")

    def test_fitness_bash_zsh_syntax_and_no_nonportable_bashisms(self) -> None:
        forbidden_constructs = ("shopt ", "< <(", "[[ ")
        for script_name in SCRIPT_NAMES:
            script_path = SCRIPTS_DIR / script_name
            for shell_binary in available_shells():
                check_run = subprocess.run(
                    [shell_binary, "-n", str(script_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    check_run.returncode,
                    0,
                    f"{shell_binary} -n failed on {script_name}: {check_run.stderr}",
                )
            for line_no, line in enumerate(script_path.read_text(encoding="utf-8").splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                for token in forbidden_constructs:
                    self.assertNotIn(
                        token,
                        line,
                        f"{script_name}:{line_no} contains non-portable bashism {token!r}",
                    )

    def test_fitness_source_header_strict_and_book_standard_citations(self) -> None:
        self.assertTrue((REPO_ROOT / ".source-header.json").is_file(), ".source-header.json missing")
        source_header_bin = Path.home() / "githubs" / "bin" / "source-header"
        if not source_header_bin.exists():
            self.skipTest("source-header CLI not installed")
        lint_run = subprocess.run(
            [str(source_header_bin), "lint", "--strict", "."],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            lint_run.returncode,
            0,
            f"root source-header lint --strict . failed:\n{lint_run.stdout}\n{lint_run.stderr}",
        )
        for script_name in SCRIPT_NAMES:
            content = (SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
            for citation in REQUIRED_HEADER_CITATIONS:
                self.assertIn(citation, content, f"{script_name} missing citation {citation!r}")
        reset_content = (SCRIPTS_DIR / "reset.sh").read_text(encoding="utf-8")
        self.assertIn("CWE-59", reset_content)
        self.assertIn("CWE-367", reset_content)

    def test_fitness_doctree_scaffold_check_passes(self) -> None:  # ---- 3
        scaffold_run = _run_doctree_scaffold_check()
        if scaffold_run is None:
            self.skipTest("doctree CLI not installed")
        self.assertEqual(
            scaffold_run.returncode,
            0,
            f"doctree scaffold handcrafted . --check failed:\n{scaffold_run.stdout}\n{scaffold_run.stderr}",
        )

    def test_fitness_ruff_pep257_docstrings_pass(self) -> None:
        ruff_bin = Path.home() / "githubs" / "bin" / "ruff"
        if not ruff_bin.exists():
            discovered = shutil.which("ruff")
            if not discovered:
                self.skipTest("ruff not installed")
            ruff_bin = Path(discovered)
        lint_run = subprocess.run(
            [str(ruff_bin), "check", "--no-cache", "--select", "D100,D101,D103,D104", "tests"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            lint_run.returncode,
            0,
            f"ruff PEP 257 docstring check failed:\n{lint_run.stdout}\n{lint_run.stderr}",
        )

    def test_fitness_cli_audit_strict_all_six_scripts(self) -> None:
        cli_audit_bin = Path.home() / "githubs" / "bin" / "cli-audit"
        if not cli_audit_bin.exists():
            discovered = shutil.which("cli-audit")
            if not discovered:
                self.skipTest("cli-audit CLI not installed")
            cli_audit_bin = Path(discovered)
        audit_run = subprocess.run(
            [str(cli_audit_bin), "--strict", *(str(SCRIPTS_DIR / name) for name in SCRIPT_NAMES)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            audit_run.returncode,
            0,
            f"cli-audit --strict failed:\n{audit_run.stdout}\n{audit_run.stderr}",
        )
        self.assertIn("Summary: PASS", audit_run.stdout)

    def test_fitness_track_manifest_and_scaffold_layout_contract(self) -> None:  # ---- 4
        manifest_path = REPO_ROOT / ".doctree-track.yaml"
        self.assertTrue(manifest_path.is_file(), ".doctree-track.yaml missing")
        manifest_text = manifest_path.read_text(encoding="utf-8")
        self.assertIn("track: software-architecture", manifest_text)
        for declared_lang in ("python", "sql", "bash"):
            self.assertIn(f"- {declared_lang}", manifest_text)

        for required_dir in REQUIRED_HANDCRAFTED_DIRS:
            self.assertTrue((REPO_ROOT / required_dir).is_dir(), f"missing dir: {required_dir}")
        for required_doc in REQUIRED_HANDCRAFTED_DOCS:
            self.assertTrue((REPO_ROOT / required_doc).is_file(), f"missing doc: {required_doc}")
        for script_name in SCRIPT_NAMES:
            script_path = SCRIPTS_DIR / script_name
            self.assertTrue(script_path.is_file() and os.access(script_path, os.X_OK), script_name)

        run_text = (SCRIPTS_DIR / "run.sh").read_text(encoding="utf-8")
        test_text = (SCRIPTS_DIR / "test.sh").read_text(encoding="utf-8")
        for extension_branch in ("*.py)", "*.sh)", "*.sql)", "*.ts|*.mts|*.cts)", "*.js|*.mjs|*.cjs)"):
            self.assertIn(extension_branch, run_text)
            self.assertIn(extension_branch, test_text)


if __name__ == "__main__":
    unittest.main()

# ======== 노트 ========
# 1 ShellVariableAuditRule 파라미터 객체
#   설명: 6개 위치 인자로 전달되던 셸 변수 감사 정규식·금지 집합을 불변 값 객체로 통합해 위치 결합(Connascence of Position)을 제거한다.
#   관련: 『리팩터링 2판』 Ch.6(Introduce Parameter Object), 『소프트웨어 아키텍처 The Hard Parts』 Ch.2
#   개념: 파라미터 객체, 위치 결합 해소
# 2 arch-fitness.py --strict AST 피트니스 위임
#   설명: 자체 구현의 사각지대(FF-06 import 수·팬아웃, McCabe CC, Python FF-05, FF-07 Py3.9)를 제거하고 표준 arch-fitness.py --strict에 단일 위임한다.
#   관련: 『Building Evolutionary Architectures 2nd Ed.』 (https://nealford.com), ISO/IEC 25010:2023 Maintainability
#   개념: 진화적 아키텍처 피트니스 함수, SSOT 도구 위임
# 3 doctree scaffold handcrafted . --check SSOT 드리프트 게이트
#   설명: 트랙의 6종 정준 스크립트·디렉토리·문서·.gitignore가 doctree SSOT와 1바이트라도 어긋나면 즉시 실패한다.
#   관련: 『실용주의 프로그래머』 Ch.2(DRY/SSOT), 『Building Evolutionary Architectures 2nd Ed.』
#   개념: SSOT 드리프트 차단, 피트니스 게이트
# 4 트랙 매니페스트·스캐폴드 구조 계약 검증
#   설명: .doctree-track.yaml 선언 언어와 필수 handcrafted 디렉토리·문서·실행 스크립트 6종의 구조 계약을 상시 검증한다.
#   관련: 『실용주의 프로그래머』 Ch.2(DRY/SSOT), ISO/IEC 25010:2023 Maintainability
#   개념: 스캐폴드 계약 검증
