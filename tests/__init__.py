# ---
# title: tests/__init__.py
# description: software-architecture 트랙 테스트 패키지 초기화 모듈(python3 -B -m unittest 자동 탐색 지원)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Python 표준 unittest 기본 탐색(`python3 -B -m unittest`)이 추가 인자 없이 tests/ 하위 모든 테스트 모듈을
#   자동으로 발견·실행할 수 있도록 정규 패키지로 선언한다.
#   참고: Python unittest Discovery Docs (https://docs.python.org/3/library/unittest.html#test-discovery),
#   『유닛 테스팅 단위 테스트』 Ch.1, ISO/IEC 25010:2023 Maintainability.
# [동작] 입력: 없음 → 처리: 패키지 마커로 동작(런타임 부작용 없음) → 출력: tests.* 모듈 탐색 가능
# [확인] python3 -B -m unittest, /usr/bin/python3 -B -m unittest, pytest, arch-fitness.py --strict, source-header lint --strict ., ruff check --select D100,D101,D103,D104 통과
# [한계] 실행 코드를 포함하지 않는 순수 패키지 마커 파일이다.
"""Test package for software-architecture handcrafted track scripts and fitness gates."""

from __future__ import annotations
