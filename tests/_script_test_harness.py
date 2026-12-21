# ---
# title: tests/_script_test_harness.py
# description: scripts/*.sh 6종 테스트 모듈이 공유하는 격리 실행 컨텍스트·스냅샷·스텁 실행기 하니스
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 1,892줄 단일 테스트 모듈과 멱등성 테스트 사이에 중복되던 환경 격리·실행·트리 스냅샷·스텁 생성 로직을
#   공통 비-테스트 하니스 모듈로 추출해 모듈 결합도(FF-06)와 중복(DRY)을 해소하고,
#   실제 행위 테스트 스위트 기반 변이 실행(shadow scripts dir 오버라이드)을 지원한다.
#   참고: 『리팩터링 2판』 Ch.6·Ch.8(Extract Module, Introduce Parameter Object),
#   『소프트웨어 아키텍처 The Hard Parts』 Ch.2(Connascence), 『실용주의 프로그래머』 Ch.2,
#   Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015),
#   ISO/IEC 25010:2023 Maintainability, POSIX.1-2024.
# [동작] 입력: ExecutionContext 파라미터 객체, 대상 스크립트 이름·경로·인자 목록, 선택적 스크립트 디렉터리 오버라이드 →
#   처리: PYTHONDONTWRITEBYTECODE·PATH·TMPDIR·LC_ALL을 격리해 bash/zsh 서브프로세스를 실행하고
#   디렉토리 트리 바이트·모드·심링크 스냅샷 및 변이 섀도 스크립트 경로 리졸브를 제공 →
#   출력: subprocess.CompletedProcess, 결정적 트리 스냅샷 딕셔너리, 또는 활성 스크립트 경로
# [확인] tests/ 전수 unittest·pytest+Hypothesis·arch-fitness.py --strict·ruff check·source-header lint --strict . 통과
# [한계] 테스트 전용 지원 모듈이며 프로덕션 패키지로 외부 배포되지 않는다.
"""Shared isolated execution harness, snapshot utilities, and stub helpers for track script tests."""

from __future__ import annotations

import contextlib
import contextvars
import os
import stat
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
TESTS_DIR = REPO_ROOT / "tests"
_SCRIPTS_DIR_OVERRIDE: contextvars.ContextVar[Path | None] = contextvars.ContextVar(
    "freeride_scripts_dir_override", default=None
)
SCRIPT_NAMES = (
    "help.sh",
    "locate.sh",
    "reset.sh",
    "run.sh",
    "snippets.sh",
    "test.sh",
)


def get_scripts_dir() -> Path:
    """Return active scripts directory, honoring thread-safe mutation-suite overrides."""
    active_override = _SCRIPTS_DIR_OVERRIDE.get()
    if active_override is not None:
        return active_override
    env_override = os.environ.get("FREERIDE_SCRIPTS_DIR_OVERRIDE")
    if env_override:
        return Path(env_override)
    return SCRIPTS_DIR


def resolve_script(script_name: str) -> Path:
    """Resolve a canonical track script path under the active scripts directory."""
    return get_scripts_dir() / script_name


@contextlib.contextmanager
def override_scripts_dir(scripts_dir: Path) -> Iterator[Path]:
    """Temporarily redirect script resolution in the current thread/context."""  # ---- 1
    token = _SCRIPTS_DIR_OVERRIDE.set(scripts_dir)
    try:
        yield scripts_dir
    finally:
        _SCRIPTS_DIR_OVERRIDE.reset(token)


@dataclass(frozen=True)
class ExecutionContext:
    """Isolated shell execution parameters (Fowler: Introduce Parameter Object)."""  # ---- 2

    working_dir: Path
    temp_probe_dir: Path
    shell_binary: str = "/bin/bash"
    extra_bin: Path | None = None
    locale: str = "C"
    custom_tmpdir: str | None = None
    extra_env: tuple[tuple[str, str], ...] = ()


def build_isolated_env(context: ExecutionContext) -> dict[str, str]:
    """Construct a deterministic environment with isolated TMPDIR, PATH, and locale."""
    environment = os.environ.copy()
    environment.pop("PYTHONDONTWRITEBYTECODE", None)
    environment.pop("PYTHONPYCACHEPREFIX", None)
    environment.pop("FREERIDE_TRACK_ROOT", None)
    environment.pop("GREP_OPTIONS", None)
    environment.pop("NO_COLOR", None)
    base_path = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
    environment["PATH"] = f"{context.extra_bin}:{base_path}" if context.extra_bin else base_path
    environment["TMPDIR"] = (
        context.custom_tmpdir if context.custom_tmpdir is not None else str(context.temp_probe_dir)
    )
    environment["LC_ALL"] = context.locale
    for env_key, env_value in context.extra_env:
        environment[env_key] = env_value
    return environment


def execute_script(
    script_path: Path,
    arguments: list[str],
    context: ExecutionContext,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """Execute a shell script under the configured shell binary and isolated environment."""
    return subprocess.run(
        [context.shell_binary, str(script_path), *arguments],
        cwd=str(context.working_dir),
        env=build_isolated_env(context),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_track_script(
    script_name: str,
    arguments: list[str],
    context: ExecutionContext,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """Execute one of the repository's canonical scripts/*.sh entrypoints directly."""
    return subprocess.run(
        [str(resolve_script(script_name)), *arguments],
        cwd=str(context.working_dir),
        env=build_isolated_env(context),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def available_shells() -> list[str]:
    """Return installed executable bash/zsh shells for cross-shell differential testing."""
    candidates = ["/bin/bash", "/bin/zsh", "/opt/homebrew/bin/bash"]
    return [shell for shell in candidates if os.path.isfile(shell) and os.access(shell, os.X_OK)]


def capture_tree_snapshot(root_dir: Path) -> dict[str, tuple[str, bytes | str, int]]:
    """Capture a deterministic snapshot of entry types, bytes/link targets, and file modes."""
    snapshot: dict[str, tuple[str, bytes | str, int]] = {}
    if not root_dir.exists():
        return snapshot
    for current_dirpath, directory_names, file_names in os.walk(root_dir):
        directory_names.sort()
        file_names.sort()
        base_dir = Path(current_dirpath)
        for directory_name in directory_names:
            _snapshot_one_entry(root_dir, base_dir / directory_name, True, snapshot)
        for file_name in file_names:
            _snapshot_one_entry(root_dir, base_dir / file_name, False, snapshot)
    return snapshot


def _snapshot_one_entry(
    root_dir: Path,
    entry_path: Path,
    is_directory: bool,
    snapshot: dict[str, tuple[str, bytes | str, int]],
) -> None:
    relative_path = entry_path.relative_to(root_dir).as_posix()
    if entry_path.is_symlink():
        snapshot[relative_path] = ("symlink", os.readlink(entry_path), 0)
        return
    file_mode = stat.S_IMODE(entry_path.lstat().st_mode)
    entry_kind = "dir" if is_directory else "file"
    payload = b"" if is_directory else entry_path.read_bytes()
    snapshot[relative_path] = (entry_kind, payload, file_mode)


def make_stub_executable(bin_dir: Path, command_name: str, body: str) -> Path:
    """Create an executable stub script in an isolated PATH directory."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub_path = bin_dir / command_name
    stub_path.write_text(body, encoding="utf-8")
    stub_path.chmod(0o755)
    return stub_path


# ======== 노트 ========
# 1 섀도 스크립트 디렉터리 오버라이드 컨텍스트 매니저
#   설명: 실제 행위 테스트 스위트를 순환 프로브 없이 변이 스크립트에 실행할 수 있도록 스크립트 경로 리졸브를 안전하게 임시 전환하고 finally에서 복원한다.
#   관련: Papadakis et al. 2019 (DOI:10.1016/bs.adcom.2018.03.015), ISO/IEC/IEEE 29119-4
#   개념: 비순환 실스위트 변이 실행, 자원 복원
# 2 ExecutionContext 불변 파라미터 객체
#   설명: 작업 디렉토리·TMPDIR·셸 바이너리·PATH 스텁·로캘을 단일 값 객체로 묶어 위치 결합(Connascence of Position)을 제거한다.
#   관련: 『리팩터링 2판』 Ch.6(Introduce Parameter Object), 『소프트웨어 아키텍처 The Hard Parts』 Ch.2
#   개념: 파라미터 객체, 위치 결합 제거
