# software-architecture

- **소개**: 소프트웨어 아키텍처, 분산 시스템 트레이드오프, 진화적 아키텍처 분야의 원서를 실행 가능한 수련 과제(Kata)와 자동 검증 테스트로 전환해 축적하는 [`freeride`](https://github.com/coralstay/freeride) 핸드크래프트 학습 트랙 저장소입니다.
- **실측 · 특징**: 정준 실행 스크립트 6종(`scripts/`), 아키텍처 피트니스 · 멱등성 테스트 7개 모듈(`tests/`), 로컬 원서 디렉토리 10종(`contents/`, `.gitignore` 격리)을 갖추고 있으며, 현재 `content_data/` · `practice/` · `tips/`는 스캐폴드 초기 빈 상태입니다.
- **트랙 · 실습 실행**: [실습 진행 안내](PRACTICE_GUIDE.md) · `./scripts/help.sh` · `./scripts/run.sh practice/<도서명>/<장>/<절>`
- **규격 · 문서 지도**: [트랙 · 미러링 규격](PROJECT_STRUCTURE.md) · [전체 문서](docs/README.md) · [실습 진행 안내](PRACTICE_GUIDE.md)
- **검증 · 출처**: [실측 리포트](docs/docsync/VERIFICATION.md) · [참고 자료](references/README.md) · [프로필 대문](https://github.com/coralstay/coralstay)

## 1. 핵심 구조

[`doctree`](https://github.com/coralstay/doctree) `scaffold handcrafted` 규격에 따라 원본 도서 전처리부터 실습 · 검증 · 스니펫 추출까지 6개 표준 디렉토리로 분리합니다.

| 계층 | 역할 | 관리 방식 |
| :--- | :--- | :--- |
| `contents/` | 원본 도서 PDF 및 단계별 전처리(`ocr` · `vlm` · `md`) | 로컬 전용 (`.gitignore`) |
| `content_data/` | `contents/<도서명>/` 1:1 미러링 Intermediate Representation (중간 표현) · 이미지 · `index.json` | 로컬 전용 (`.gitignore`) |
| `practice/` | `<도서명>/<장>/<절>` 단위 4대 표준 파일(`README.md`, `PITFALLS.md`, `main.*`, `test.*`) 및 `.skeleton/` | 학습자 실습 · 일부 격리 |
| `scripts/` | 실행 · 테스트 · 초기화 · 역추적 · 스니펫 정준 셸 도구 6종 | Git 추적 (`doctree` 정본 검증) |
| `tips/` | `@snippet` 레지스트리(`snippets_registry.json`), 대시보드, 블로그 초안 | Git 추적 |
| `.opensource/` | 외부 오픈소스 명세 · 코드베이스 참조 심볼릭 링크 8종 | 로컬 전용 (`.gitignore`) |

## 2. 저장소 구조

```text
software-architecture/
├── .docsync.json            # docsync v2 선언 매니페스트 (learning_track)
├── .doctree-track.yaml      # 트랙 식별자 및 대상 언어(python) 선언
├── .source-header.json      # source-header 포함·제외 경로 규칙
├── ruff.toml                # tests/ 대상 Python 3.9 호환 린트·복잡도 설정
├── PROJECT_STRUCTURE.md     # 6대 디렉토리 및 1:1 미러링 규격
├── PRACTICE_GUIDE.md        # 수련(Kata) 6단계 진행 안내
├── docs/
│   ├── README.md            # 전체 문서 색인
│   └── docsync/             # facts.v1.json, evidence.v1.json, VERIFICATION.md
├── references/
│   └── README.md            # 대상 원서 10종, 오픈소스 8종, 공학 표준 목록
├── scripts/                 # help.sh, run.sh, test.sh, reset.sh, locate.sh, snippets.sh
├── tests/                   # 피트니스 함수·속성·동시성·멱등성 테스트 7개 모듈
├── contents/                # 원본 PDF 작업 디렉토리 (.gitignore)
├── content_data/            # 1:1 미러링 중간 표현 (.gitignore)
├── practice/                # 도서·장·절 실습 과제 (현재 초기 빈 상태)
├── tips/                    # 스니펫 레지스트리·포스트 (현재 초기 빈 상태)
└── .opensource/             # 외부 참조 심볼릭 링크 (.gitignore)
```

## 3. 빠른 시작

```bash
./scripts/help.sh
./scripts/run.sh practice/<도서명>/<장>/<절>
./scripts/test.sh practice/<도서명>/<장>/<절>
./scripts/reset.sh practice/<도서명>/<장>/<절>
./scripts/locate.sh <키워드_또는_경로>
./scripts/snippets.sh
python3 -B -m unittest tests/test_architectural_fitness.py
```

## 4. 문서 지도

| 문서 | 설명 | 경로 |
| :--- | :--- | :--- |
| 디렉토리 · 1:1 미러링 규격 | `handcrafted` 표준 디렉토리 및 미러링 규칙 | [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) |
| 실습 진행 안내 | 실행 · 테스트 · 복원 · 함정 점검 · 역추적 · 스니펫 요약 | [PRACTICE_GUIDE.md](PRACTICE_GUIDE.md) |
| 전체 문서 색인 | 트랙 문서 · 설정 · 스크립트 · 테스트 전체 안내 | [docs/README.md](docs/README.md) |
| 참고 자료 | 보유 원서 10종, 오픈소스 8종, 테스트 인용 표준 | [references/README.md](references/README.md) |
| 실측 · 문서일치 리포트 | `docsync` v2 기계 검증 요약 및 재현 명령 | [docs/docsync/VERIFICATION.md](docs/docsync/VERIFICATION.md) |
| 피트니스 함수 게이트 | 스크립트 · 헤더 · 스캐폴드 · Ruff 검증 스위트 | [tests/test_architectural_fitness.py](tests/test_architectural_fitness.py) |

## 5. 적용 경계 및 라이선스

- **계열 경계**: 이 저장소는 [`freeride`](https://github.com/coralstay/freeride) 학습 트랙에 속하며, 원본 도서 스냅샷 · 전사 · 스캐폴딩 · 검증 자동화는 [`doctree`](https://github.com/coralstay/doctree)가 담당합니다.
- **로컬 격리 범위**: 원본 도서 PDF(`contents/`), 중간 표현(`content_data/`), 외부 심볼릭 링크(`.opensource/`), 읽기 전용 과제 가이드(`practice/**/README.md`, `practice/**/assets/`, `practice/**/.skeleton/`)는 `.gitignore`로 Git 추적에서 제외합니다.
- **현황 한계**: 트랙 뼈대 · 6종 스크립트 · 7개 테스트 모듈은 구성되어 있으나, `content_data/` · `practice/` · `tips/` 산출물은 아직 생성되지 않았습니다.
- **라이선스**: [`LICENSE`](LICENSE) (`AGPL-3.0-only`)
