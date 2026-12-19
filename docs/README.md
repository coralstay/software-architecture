---
title: software-architecture-docs-index
description: software-architecture 학습 트랙의 규격·실습 안내·검증 리포트·스크립트·테스트 문서 색인
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# software-architecture 문서 색인

<!-- [왜] 트랙 루트에 있는 구조 규격, 실습 안내, 검증 리포트, 참고 문헌, 스크립트·테스트 계약을 한곳에서 찾아 이동할 수 있는 단일 색인이 필요하다. -->
<!-- [동작] 저장소에 실제로 존재하는 문서·설정·검증 산출물·실행 도구의 역할과 상대 경로를 표로 정리한다. -->
<!-- [확인] docsync check --strict . 및 ~/githubs/bin/source-header lint --strict docs/README.md 실행으로 링크 실존과 헤더 규격을 검증한다. -->
<!-- [한계] 개별 도서별 practice/ 카타와 content_data/ 중간 표현이 아직 생성되기 전 단계이므로, 현재 색인은 트랙 뼈대·스크립트·테스트 계약을 중심으로 유지한다. -->

## 1. 트랙 핵심 문서

| 문서 | 역할 | 경로 |
| :--- | :--- | :--- |
| 트랙 대문 | 5단 요약 카드, 저장소 구조, 빠른 시작, 문서 지도 | [README.md](../README.md) |
| 디렉토리 · 1:1 미러링 규격 | `handcrafted` 6대 디렉토리 구조 및 `content_data/` 1:1 미러링 정의 | [PROJECT_STRUCTURE.md](../PROJECT_STRUCTURE.md) |
| 수련 실습 안내 | 실행 · 테스트 · 초기화 · 함정 점검 · 역추적 · 스니펫 6단계 안내 | [PRACTICE_GUIDE.md](../PRACTICE_GUIDE.md) |
| 참고 자료 목록 | `contents/` 대상 도서 10종, `.opensource/` 8종, 공학 표준 목록 | [references/README.md](../references/README.md) |
| 기계 실측 · 문서일치 리포트 | `docsync` v2 기반 `facts.v1.json` 요약 및 재현 명령 | [VERIFICATION.md](docsync/VERIFICATION.md) |

## 2. 기계 검증 산출물 및 선언 매니페스트

| 파일 | 역할 | 경로 |
| :--- | :--- | :--- |
| `docsync` v2 매니페스트 | `learning_track` 유형 · 문서 매핑 · 포맷 규칙 선언 | [.docsync.json](../.docsync.json) |
| 사실 원장 (`facts.v1.json`) | 오프라인 결정론적 검증 사실 원장 | [facts.v1.json](docsync/facts.v1.json) |
| 증거 매니페스트 (`evidence.v1.json`) | 원장 `SHA-256` 해시 및 출처 기록 | [evidence.v1.json](docsync/evidence.v1.json) |
| 트랙 매니페스트 | 트랙 이름, 대상 언어(`python`), 지원 확장자 선언 | [.doctree-track.yaml](../.doctree-track.yaml) |
| 헤더 린트 설정 | `source-header` 포함 · 제외 경로 규칙 | [.source-header.json](../.source-header.json) |
| Ruff 정적 분석 설정 | `tests/` 대상 Python 3.9 호환 린트 및 복잡도 상한(`12`) | [ruff.toml](../ruff.toml) |

## 3. 실행 스크립트 및 테스트 스위트

| 구분 | 대상 경로 | 설명 |
| :--- | :--- | :--- |
| 실행 스크립트 (`scripts/`) | [help.sh](../scripts/help.sh), [run.sh](../scripts/run.sh), [test.sh](../scripts/test.sh), [reset.sh](../scripts/reset.sh), [locate.sh](../scripts/locate.sh), [snippets.sh](../scripts/snippets.sh) | `doctree scaffold handcrafted` 기준 정준 6종 셸 도구 |
| 피트니스 · 회귀 테스트 (`tests/`) | [test_architectural_fitness.py](../tests/test_architectural_fitness.py) 등 7개 테스트 모듈 | `arch-fitness`, `source-header`, `cli-audit`, `doctree`, `ruff`, 멱등성 · 경계 조건 검증 |
