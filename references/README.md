---
title: software-architecture-references
description: software-architecture 트랙의 대상 원서 디렉토리 10종, 연동 오픈소스 8종, 테스트·스크립트 공학 표준 목록
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# software-architecture 참고 자료

<!-- [왜] 학습 트랙이 다루는 원서·오픈소스 참조·공학 표준 출처를 추적 가능하게 기록해야 한다. -->
<!-- [동작] 로컬 contents/ 도서 디렉토리, .opensource/ 심볼릭 링크, 테스트 스위트 인용 표준, 상위 저장소 계열을 사실대로 분류한다. -->
<!-- [확인] 저장소 디렉토리 목록과 tests/test_architectural_fitness.py 헤더 인용을 대조해 실존 여부를 확인한다. -->
<!-- [한계] contents/와 .opensource/는 .gitignore 격리 대상이므로 원격 Git 저장소에는 본 목록만 유지된다. -->

## 1. 대상 원서 디렉토리 (`contents/`, 로컬 전용)

| 번호 | 디렉토리명 | 비고 |
| :---: | :--- | :--- |
| 1 | `Design-Patterns-for-Cloud-Native-Application` | `.gitignore` 격리 |
| 2 | `Fundermentals-of-Software-Architecture` | `.gitignore` 격리 |
| 3 | `System-Design-Interview` | `.gitignore` 격리 |
| 4 | `The-Art-Of-Scalability` | `.gitignore` 격리 |
| 5 | `restful-api` | `.gitignore` 격리 |
| 6 | `데이터-중심-어플리케이션-설계` | `.gitignore` 격리 |
| 7 | `모던-API-아키텍처-설계-전략` | `.gitignore` 격리 |
| 8 | `소프트웨어-아키텍처-The-Hard-Parts` | `.gitignore` 격리 |
| 9 | `웹-개발자를-위한-대규모-서비스를-지탱하는-기술` | `.gitignore` 격리 |
| 10 | `웹-앱-api-개발을-위한-그래프큐엘` | `.gitignore` 격리 |

## 2. 연동 오픈소스 참조 (`.opensource/`, 로컬 전용 심볼릭 링크)

- `docker-docs`
- `graphql-spec`
- `kubernetes`
- `kubernetes-website`
- `linux`
- `opentelemetry-specification`
- `postgres`
- `prometheus`

## 3. 테스트 · 스크립트 인용 공학 표준 (`tests/test_architectural_fitness.py`)

- 도서: `Building Evolutionary Architectures 2nd Ed.` (Neal Ford 외), `소프트웨어 아키텍처 The Hard Parts` (Connascence), `리팩터링 2판`, `읽기 쉬운 코드`, `Code Complete 2`, `Efficient Linux at the Command Line`
- 규격 · 가이드: `ISO/IEC 25010:2023`, `POSIX.1-2024`, `PEP 8`, `PEP 257`, `clig.dev`, `Google Shell Style Guide`, `MITRE CWE-59`, `MITRE CWE-367`

## 4. 상위 계열 저장소

- 수련 트랙 모음: [`coralstay/freeride`](https://github.com/coralstay/freeride)
- 전사 · 스캐폴딩 · 검증 자동화 툴체인: [`coralstay/doctree`](https://github.com/coralstay/doctree)
- 프로필 대문: [`coralstay/coralstay`](https://github.com/coralstay/coralstay)
