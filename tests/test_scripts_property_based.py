# ---
# title: tests/test_scripts_property_based.py
# description: scripts/*.sh 6종의 Hypothesis + stdlib 100회 시드 폴백 이중 호환 프로퍼티 기반 테스트(PBT)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 멱등성 회귀 파일에서 프로퍼티 기반 테스트(PBT)를 응집도 높은 독립 모듈로 분리해
#   단위 회귀와 무작위 입력 불변성 검증의 관심사를 분리하고 모듈 결합도(FF-06)를 낮춘다.
#   참고: 『리팩터링 2판』 Ch.6(Extract Module), 『소프트웨어 아키텍처 The Hard Parts』,
#   『유닛 테스팅 단위 테스트』 Ch.4, ISO/IEC 25010:2023 Maintainability, POSIX.1-2024 §12.2.
# [동작] 준비: Hypothesis 가용 시 @given 전략, 미가용 시 시드 고정 stdlib 100회 루프 생성 →
#   실행: help/locate/snippets/reset/run/test.sh에 임의 디렉토리명·키워드·손상 바이트·종료 코드를 주입해 2회 연속 실행 →
#   단언: 출력·종료 코드·파일 트리 멱등성(f(f(x))==f(x))과 TMPDIR 무누수 검증
# [확인] python3 -B -m unittest(stdlib 100회 폴백), /usr/bin/python3 -B -m unittest, pytest+Hypothesis, arch-fitness.py --strict, source-header lint --strict ., ruff check 통과
# [한계] 실행 시간 균형을 위해 C/C++ 컴파일 프로퍼티는 조합(pairwise)·회귀 테스트에서 검증하고 PBT는 고속 경로(py/sql/shell)에 집중한다.
"""Dual Hypothesis and seeded-stdlib property-based tests for all six track scripts."""

from __future__ import annotations

import os
import random
import stat
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

try:
    from hypothesis import given, settings, strategies

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

try:
    from tests._script_test_harness import (
        ExecutionContext,
        capture_tree_snapshot,
        run_track_script,
    )
except ModuleNotFoundError:
    from _script_test_harness import (  # type: ignore[no-redef]
        ExecutionContext,
        capture_tree_snapshot,
        run_track_script,
    )


FALLBACK_ITERATIONS = 100
SAFE_DIR_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789 _-()[]가나다라마바사실습과제"
)
KEYWORD_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789 _-.*+?[]()가나다실습"
)
SNIPPETS_RESERVED_FLAGS = frozenset(
    {
        "-h",
        "--help",
        "-V",
        "--version",
        "--",
        "--list",
        "--status",
        "--verify",
        "--export",
        "--export-path",
        "--export-blog",
        "--export-blog-dir",
        "--include-unverified",
        "--path",
        "--reviewer",
    }
)


def _random_directory_name(generator: random.Random) -> str:
    prefixes = ["", " ", "-", "한글 ", "kata "]
    suffixes = ["", " ", " 실습", "_01"]
    core = "".join(
        generator.choice(SAFE_DIR_ALPHABET) for _ in range(generator.randint(2, 10))
    )
    candidate_name = f"{generator.choice(prefixes)}{core}{generator.choice(suffixes)}"
    candidate_name = candidate_name.replace("/", "_").replace("\x00", "")
    if (
        not candidate_name.strip()
        or candidate_name in {".", "..", ".skeleton"}
        or candidate_name.startswith(".")
    ):
        candidate_name = f"kata {generator.randint(1, 9999)}"
    return candidate_name


def _random_keyword(generator: random.Random, forbidden: set[str] | frozenset[str]) -> str:
    prefixes = ["", "-", "--", "[", "한글-"]
    for _ in range(50):
        core = "".join(
            generator.choice(KEYWORD_ALPHABET) for _ in range(generator.randint(2, 12))
        )
        keyword = f"{generator.choice(prefixes)}{core}".strip("\r\n")
        if keyword and keyword not in forbidden:
            return keyword
    return "fallback-token"


def _dual_property(
    *,
    build_strategies: Callable[[], dict[str, object]],
    generate_fallback: Callable[[random.Random], dict[str, object]],
    max_examples: int = 25,
    seed: int = 20261211,
) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Run with Hypothesis @given when available, else seeded stdlib loop."""  # ---- 1

    def decorator(test_func: Callable[..., None]) -> Callable[..., None]:
        if HAS_HYPOTHESIS:
            strategy_kwargs = build_strategies()

            @settings(max_examples=max_examples, deadline=None, database=None)
            @given(**strategy_kwargs)
            def wrapped_hypothesis(self: unittest.TestCase, **kwargs: object) -> None:
                test_func(self, **kwargs)

            wrapped_hypothesis.__name__ = test_func.__name__
            return wrapped_hypothesis

        def wrapped_fallback(self: unittest.TestCase) -> None:
            generator = random.Random(seed)
            for iteration in range(FALLBACK_ITERATIONS):
                kwargs = generate_fallback(generator)
                with self.subTest(iteration=iteration):
                    test_func(self, **kwargs)

        wrapped_fallback.__name__ = test_func.__name__
        return wrapped_fallback

    return decorator


def _hypothesis_directory_name() -> object:
    return (
        strategies.text(alphabet=SAFE_DIR_ALPHABET, min_size=1, max_size=14)
        .filter(lambda text: text not in {".", "..", ".skeleton"})
        .filter(lambda text: not text.startswith(".") and bool(text.strip()))
    )


def _hypothesis_keyword(forbidden: set[str] | frozenset[str]) -> object:
    return strategies.text(alphabet=KEYWORD_ALPHABET, min_size=1, max_size=14).filter(
        lambda text: text not in forbidden
    )


def _corrupt_kata_file(
    destination_file: Path,
    sentinel_file: Path,
    mutation_kind: str,
    corrupt_bytes: bytes,
) -> None:
    if mutation_kind == "overwrite":
        destination_file.write_bytes(corrupt_bytes)
    elif mutation_kind == "readonly":
        destination_file.write_bytes(corrupt_bytes)
        destination_file.chmod(0o444)
    elif mutation_kind == "symlink":
        if destination_file.exists() or destination_file.is_symlink():
            destination_file.unlink()
        os.symlink(str(sentinel_file), destination_file)
    elif mutation_kind == "delete" and (
        destination_file.exists() or destination_file.is_symlink()
    ):
        destination_file.unlink()


class TestScriptsPropertyBased(unittest.TestCase):
    """Dual Hypothesis + seeded stdlib property-based tests for all six scripts."""

    @_dual_property(
        build_strategies=lambda: {
            "arguments": strategies.lists(
                strategies.text(alphabet=KEYWORD_ALPHABET, min_size=0, max_size=12),
                min_size=1,
                max_size=3,
            ).filter(lambda values: values not in (["-h"], ["--help"], ["-V"], ["--version"]))
        },
        generate_fallback=lambda generator: {
            "arguments": [
                _random_keyword(generator, {"-h", "--help", "-V", "--version"})
                for _ in range(generator.randint(1, 3))
            ]
        },
        max_examples=30,
        seed=101,
    )
    def test_pbt_help_rejects_arbitrary_non_help_args(self, arguments: list[str]) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            context = ExecutionContext(workspace, temp_probe_dir)
            first_run = run_track_script("help.sh", arguments, context)
            second_run = run_track_script("help.sh", arguments, context)
            self.assertNotEqual(first_run.returncode, 0)
            self.assertEqual(
                (first_run.returncode, first_run.stdout, first_run.stderr),
                (second_run.returncode, second_run.stdout, second_run.stderr),
            )
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        build_strategies=lambda: {
            "dir_name": _hypothesis_directory_name(),
            "keyword": _hypothesis_keyword({"-h", "--help", "-V", "--version", "--tree", "--"}),
        },
        generate_fallback=lambda generator: {
            "dir_name": _random_directory_name(generator),
            "keyword": _random_keyword(
                generator, {"-h", "--help", "-V", "--version", "--tree", "--"}
            ),
        },
        max_examples=30,
        seed=202,
    )
    def test_pbt_locate_fixed_string_and_idempotency(
        self, dir_name: str, keyword: str
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / dir_name
            kata_dir.mkdir(parents=True)
            (kata_dir / "note.txt").write_text(f"prefix {keyword} suffix\n", encoding="utf-8")

            context = ExecutionContext(workspace, temp_probe_dir)
            is_option_shaped = keyword.startswith("-")
            query_args = ["--", keyword] if is_option_shaped else [keyword]
            if is_option_shaped:
                self.assertEqual(run_track_script("locate.sh", [keyword], context).returncode, 2)
            first_run = run_track_script("locate.sh", query_args, context)
            second_run = run_track_script("locate.sh", query_args, context)
            self.assertEqual(
                first_run.returncode, 0, f"failed for keyword={keyword!r}: {first_run.stderr}"
            )
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertIn(keyword, first_run.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        build_strategies=lambda: {
            "dir_name": _hypothesis_directory_name(),
            "keyword": _hypothesis_keyword(SNIPPETS_RESERVED_FLAGS),
        },
        generate_fallback=lambda generator: {
            "dir_name": _random_directory_name(generator),
            "keyword": _random_keyword(generator, SNIPPETS_RESERVED_FLAGS),
        },
        max_examples=30,
        seed=303,
    )
    def test_pbt_snippets_fallback_fixed_string_and_idempotency(
        self, dir_name: str, keyword: str
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / dir_name
            kata_dir.mkdir(parents=True)
            (kata_dir / "main.py").write_text(f"# token: {keyword}\n", encoding="utf-8")

            context = ExecutionContext(workspace, temp_probe_dir)
            is_option_shaped = keyword.startswith("-")
            query_args = ["--", keyword] if is_option_shaped else [keyword]
            if is_option_shaped:
                self.assertEqual(run_track_script("snippets.sh", [keyword], context).returncode, 2)
            first_run = run_track_script("snippets.sh", query_args, context)
            second_run = run_track_script("snippets.sh", query_args, context)
            self.assertEqual(
                first_run.returncode, 0, f"failed for keyword={keyword!r}: {first_run.stderr}"
            )
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertIn(keyword, first_run.stdout)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        build_strategies=lambda: {
            "dir_names": strategies.lists(
                _hypothesis_directory_name(), min_size=1, max_size=3, unique=True
            ),
            "skeleton_payloads": strategies.fixed_dictionaries(
                {
                    "main.py": strategies.binary(min_size=0, max_size=80),
                    "test.py": strategies.binary(min_size=0, max_size=80),
                    "main.sql": strategies.binary(min_size=0, max_size=80),
                }
            ),
            "mutation_kind": strategies.sampled_from(["overwrite", "delete", "readonly", "symlink"]),
            "corrupt_bytes": strategies.binary(min_size=0, max_size=60),
        },
        generate_fallback=lambda generator: {
            "dir_names": list(
                dict.fromkeys(_random_directory_name(generator) for _ in range(generator.randint(1, 3)))
            ),
            "skeleton_payloads": {
                "main.py": generator.randbytes(generator.randint(0, 80)),
                "test.py": generator.randbytes(generator.randint(0, 80)),
                "main.sql": generator.randbytes(generator.randint(0, 80)),
            },
            "mutation_kind": generator.choice(["overwrite", "delete", "readonly", "symlink"]),
            "corrupt_bytes": generator.randbytes(generator.randint(0, 60)),
        },
        max_examples=30,
        seed=404,
    )
    def test_pbt_reset_idempotency_and_corruption_recovery(
        self,
        dir_names: list[str],
        skeleton_payloads: dict[str, bytes],
        mutation_kind: str,
        corrupt_bytes: bytes,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            sentinel_file = workspace / "sentinel.txt"
            sentinel_file.write_bytes(b"SENTINEL")

            for dir_name in dir_names:
                kata_dir = workspace / "practice" / dir_name
                skeleton_dir = kata_dir / ".skeleton"
                skeleton_dir.mkdir(parents=True, exist_ok=True)
                for file_name, payload in skeleton_payloads.items():
                    (skeleton_dir / file_name).write_bytes(payload)
                    _corrupt_kata_file(
                        kata_dir / file_name, sentinel_file, mutation_kind, corrupt_bytes
                    )

            context = ExecutionContext(workspace, temp_probe_dir)
            first_run = run_track_script("reset.sh", ["practice"], context)
            first_snapshot = capture_tree_snapshot(workspace / "practice")
            second_run = run_track_script("reset.sh", ["practice"], context)
            second_snapshot = capture_tree_snapshot(workspace / "practice")

            self.assertEqual(first_run.returncode, 0, first_run.stderr)
            self.assertEqual(second_run.returncode, 0, second_run.stderr)
            self.assertEqual(first_run.stdout, second_run.stdout)
            self.assertEqual(first_run.stderr, second_run.stderr)
            self.assertEqual(first_snapshot, second_snapshot, "reset(reset(x)) != reset(x)")
            self.assertEqual(sentinel_file.read_bytes(), b"SENTINEL")
            self._assert_restored_payloads(workspace, dir_names, skeleton_payloads)
            self.assertEqual(os.listdir(temp_probe_dir), [])

    def _assert_restored_payloads(
        self,
        workspace: Path,
        dir_names: list[str],
        skeleton_payloads: dict[str, bytes],
    ) -> None:
        for dir_name in dir_names:
            kata_dir = workspace / "practice" / dir_name
            for file_name, payload in skeleton_payloads.items():
                destination_file = kata_dir / file_name
                self.assertFalse(destination_file.is_symlink())
                self.assertEqual(destination_file.read_bytes(), payload)
                self.assertEqual(stat.S_IMODE(destination_file.stat().st_mode), 0o644)

    @_dual_property(
        build_strategies=lambda: {
            "dir_name": _hypothesis_directory_name(),
            "kind": strategies.sampled_from(["sql", "sql", "py"]),
            "payload": strategies.text(alphabet=KEYWORD_ALPHABET, min_size=1, max_size=40),
            "exit_code": strategies.integers(min_value=0, max_value=125),
        },
        generate_fallback=lambda generator: {
            "dir_name": _random_directory_name(generator),
            "kind": "py" if generator.random() < 0.1 else "sql",
            "payload": _random_keyword(generator, set()),
            "exit_code": generator.randint(0, 125),
        },
        max_examples=25,
        seed=505,
    )
    def test_pbt_run_sh_idempotency_and_exit_code(
        self, dir_name: str, kind: str, payload: str, exit_code: int
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / dir_name
            kata_dir.mkdir(parents=True)
            if kind == "sql":
                content = f"-- {payload}\nSELECT 1;\n"
                (kata_dir / "main.sql").write_text(content, encoding="utf-8")
                expected_exit_code = 0
                expected_stdout = content
                arguments = [str(kata_dir)]
            else:
                (kata_dir / "main.py").write_text(
                    "import sys\n"
                    "print(sys.argv[1])\n"
                    f"sys.exit({exit_code})\n",
                    encoding="utf-8",
                )
                expected_exit_code = exit_code
                expected_stdout = f"{payload}\n"
                arguments = [str(kata_dir), payload]

            context = ExecutionContext(workspace, temp_probe_dir)
            first_run = run_track_script("run.sh", arguments, context)
            second_run = run_track_script("run.sh", arguments, context)
            self.assertEqual(first_run.returncode, expected_exit_code)
            self.assertEqual(first_run.stdout, expected_stdout)
            self.assertEqual(
                (first_run.returncode, first_run.stdout, first_run.stderr),
                (second_run.returncode, second_run.stdout, second_run.stderr),
            )
            self.assertEqual(os.listdir(temp_probe_dir), [])

    @_dual_property(
        build_strategies=lambda: {
            "dir_name": _hypothesis_directory_name(),
            "mode": strategies.sampled_from(["sql_valid", "sql_invalid", "sql_block_comment", "py"]),
            "keyword": strategies.sampled_from(
                ["SELECT", "select", "CREATE", "INSERT", "EXPLAIN", "Explain"]
            ),
            "exit_code": strategies.integers(min_value=0, max_value=125),
        },
        generate_fallback=lambda generator: {
            "dir_name": _random_directory_name(generator),
            "mode": "py"
            if generator.random() < 0.1
            else generator.choice(["sql_valid", "sql_invalid", "sql_block_comment"]),
            "keyword": generator.choice(
                ["SELECT", "select", "CREATE", "INSERT", "EXPLAIN", "Explain"]
            ),
            "exit_code": generator.randint(0, 125),
        },
        max_examples=25,
        seed=606,
    )
    def test_pbt_test_sh_idempotency_and_verdict(
        self, dir_name: str, mode: str, keyword: str, exit_code: int
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_root:
            workspace = Path(temp_root).resolve()
            temp_probe_dir = workspace / "tmp_probe"
            temp_probe_dir.mkdir()
            kata_dir = workspace / "practice" / dir_name
            kata_dir.mkdir(parents=True)
            if mode == "sql_valid":
                (kata_dir / "test.sql").write_text(f"{keyword} 1;\n", encoding="utf-8")
                expected_exit_code = 0
            elif mode == "sql_invalid":
                (kata_dir / "test.sql").write_text("-- no ddl or dml here\n", encoding="utf-8")
                expected_exit_code = 1
            elif mode == "sql_block_comment":
                (kata_dir / "test.sql").write_text(f"/* {keyword} 1; */\n", encoding="utf-8")
                expected_exit_code = 1
            else:
                (kata_dir / "test.py").write_text(
                    f"import sys\nsys.exit({exit_code})\n", encoding="utf-8"
                )
                expected_exit_code = exit_code

            context = ExecutionContext(workspace, temp_probe_dir)
            first_run = run_track_script("test.sh", [str(kata_dir)], context)
            second_run = run_track_script("test.sh", [str(kata_dir)], context)
            self.assertEqual(first_run.returncode, expected_exit_code)
            self.assertEqual(
                (first_run.returncode, first_run.stdout, first_run.stderr),
                (second_run.returncode, second_run.stdout, second_run.stderr),
            )
            self.assertEqual(os.listdir(temp_probe_dir), [])


if __name__ == "__main__":
    sys.exit(unittest.main())

# ======== 노트 ========
# 1 Hypothesis / stdlib 100회 이중 호환 프로퍼티 데코레이터
#   설명: Hypothesis 설치 환경에서는 축소(shrinking) 포함 @given을 사용하고, 순수 표준 라이브러리 환경에서는 시드 고정 100회 반복으로 무외부의존성 계약을 유지한다.
#   관련: 『유닛 테스팅 단위 테스트』 Ch.4, dev-toolchain decision-26
#   개념: 이중 실행 PBT, 결정적 시드 폴백
