# auth-service 구현 체크리스트

`AU-xx` 항목 **상태의 단일 원본**이다. 항목의 범위·완료 기준·검증은 `sp-docs/plan/phase1.md` §4의 같은 ID를 본다. 2차의 `AU-12` 부터는 `sp-docs/plan/phase2-auth-member.md` 의 같은 ID를 본다.

줄 형식: `- [ ] <ID> <이름> · 상태 <todo|doing|review|blocked|done>`
`blocked`는 줄 끝에 `· 사유: ...`를 붙인다. 사유는 다음 작업자가 이어받을 수 있을 만큼 구체적으로 적는다. 커밋 해시는 적지 않는다 — 작업 항목 하나가 커밋 하나이므로 `git log` 가 기록이다. 앞 항목 줄들의 `· 커밋 …` 은 2026-12-12 `D-56` 전의 기록이다.

절차는 `sp-docs/process/dev-workflow.md`를 따른다.

## 상태

| 상태 | 의미 |
| --- | --- |
| `todo` | 시작 전 |
| `doing` | 구현·테스트 중 |
| `review` | **테스트 통과, 리뷰 사이클 안** (리뷰 중이거나 수정 중) |
| `done` | 리뷰 APPROVED + 커밋·푸시 완료 |
| `blocked` | 진행 불가. 사유를 구체적으로 적는다 |

**`doing`에서 곧바로 `done`으로 가지 않는다.** 리뷰를 거치지 않은 항목은 완료가 아니다.
2라운드 이상이면 줄 끝에 `· 리뷰 2라운드`를 붙인다.

**여러 워커가 이 파일을 고칠 수 있다.** 자기 항목의 줄만 수정하고, 파일을 재정렬하거나 다른 줄을 건드리지 않는다 (`sp-docs/process/orchestration.md` §6).

## 기반 단계 (순차)

뒤의 모든 항목이 의존한다. 순서대로 진행한다.

- [x] AU-01 프로젝트 스캐폴딩 · 상태 done
- [x] AU-02 공통 기반 · 상태 done
- [x] AU-03 도메인 기반 · 상태 done
- [x] AU-03R 토큰 컬럼 폭 정정 · 상태 done

> **AU-03R이 왜 있나** — AU-03은 `done`이지만 `refresh_token.token`이 `VARCHAR(512)`인데 이 서비스가 발급하는 토큰은 541~557자다. AU-06에서 로그인이 막혀 드러났다. `phase1.md` §2.6 #2에 해당하므로 AU-03을 고치지 않고 후속 항목으로 처리한다. **`V2`를 수정하지 않는다** — 이미 적용되어 Flyway 체크섬이 깨진다.
- [x] AU-04 보안 기반 · 상태 done

## 기능 단계

기반 산출물을 읽기만 하고 자기 파일을 만든다. 기반 경로의 파일을 고쳐야 하면 BLOCKED로 보고한다.

- [x] AU-05 계정 생성과 이메일 중복 확인 · 상태 done · 리뷰 3라운드
- [x] AU-06 로그인 · 상태 done
- [x] AU-07 토큰 재발급과 로그아웃 · 상태 done
- [x] AU-08 비밀번호 변경 · 상태 done · 리뷰 2라운드
- [x] AU-09 계정 탈퇴 · 상태 done
- [x] AU-10 내 계정 조회 · 상태 done
- [x] AU-11 마무리 · 상태 done · 리뷰 2라운드

`AU-05`·`AU-08`·`AU-09`·`AU-10`이 `AccountService`·`AccountController`를 공유하고, `AU-06`·`AU-07`이 `AuthService`·`AuthController`를 공유한다. 저장소에 워커가 하나이므로 순차로 진행한다.

## 통합 검증

`I-xx`의 상태 원본은 **`sp-board`의 `docs/checklist.md`**다. 여기에 적지 않는다.

1차의 `I-xx` 는 **AU-11·M-11·B-09가 모두 `done`이 된 뒤에** 시작한다. 2차의 `I-xx` 는 `sp-docs/plan/phase2-frontend-integration.md` §1.3 을 따른다.

## 2차 기능 확장

범위·의존·완료 기준·검증은 `sp-docs/plan/phase2-auth-member.md` 다. 단계와 순서는 그 문서의 §1 이다.

- [x] AU-12 2차 마이그레이션과 엔티티 · 상태 done · 커밋 9e24118
- [x] AU-13 에러 코드·예외 매핑·경로 선언 · 상태 done · 커밋 09b25b7
- [x] AU-14 메일 발송 기반 · 상태 done · 커밋 f7c4209
- [x] AU-15 링크 토큰 발급 작업 · 상태 done · 커밋 7f8211e
- [x] AU-16 이메일 인증과 미인증 로그인 차단 · 상태 done · 커밋 f188b75
- [x] AU-17 비밀번호 재설정 · 상태 done · 커밋 94eeffc
- [x] AU-18 로그인 잠금 · 상태 done · 커밋 e28a265 · 리뷰 3라운드
- [x] AU-19 요청 수 제한 — auth · 상태 done · 커밋 8b21a6c · 리뷰 2라운드
- [x] AU-20 계정 목록 (ADMIN) · 상태 done · 커밋 3002ad4
- [x] AU-21 만료 토큰·오래된 잠금 행 정리 · 상태 done · 커밋 151c325
- [x] AU-22 비밀번호 변경·탈퇴·재설정 확인이 계정을 먼저 잠근다 · 상태 done · 커밋 739faa2 · 리뷰 2라운드
- [x] AU-23 로그인 실패를 한 문장 upsert 로 센다 · 상태 done · 커밋 3e012c2 · 리뷰 2라운드
- [x] AU-24 메일이 나가지 못해도 받은 링크가 산다 — 앞 토큰은 발송 뒤 지우고, 발급과 발송의 실행기를 나눈다 · 상태 done · 커밋 8050d0b · 리뷰 1라운드
- [x] AU-25 가입의 UNIQUE 충돌 — 잡는 코드를 그 충돌로 좁히고, Hibernate 가 남기는 ERROR 를 버린다 · 상태 done · 커밋 c1c53cc · 리뷰 1라운드
- [x] AU-26 운영 프로파일의 INFO 문턱과 기동 가드 · 상태 done · 커밋 52503d4 · 리뷰 1라운드
- [x] AU-27 `logback-spring.xml` 의 내용 단언을 강화한다 · 상태 done · 커밋 a12942e · 리뷰 1라운드
- [x] AU-28 기동 가드가 막는 설정을 넓힌다 · 상태 done · 커밋 5a42b2a · 리뷰 1라운드
- [x] AU-29 로그 설정 파일의 단언, 테스트에서만 쓰는 H2, 낡은 주석 · 상태 done · 커밋 e54625d · 리뷰 1라운드
- [x] AU-30 jar 에서 로컬 설정을 빼고 낡은 주석을 고친다 · 상태 done · 커밋 861aa62 · 리뷰 1라운드
- [x] AU-31 가입과 중복 확인은 ASCII 로 된 이메일만 받는다 · 상태 done · 커밋 07eab60 · 리뷰 1라운드
- [x] AU-32 표의 콜레이션을 마이그레이션에 적는다 · 상태 done · 커밋 dcc5e7a · 리뷰 1라운드
- [x] AU-33 CORS 처리가 거부한 요청의 응답을 테스트로 고정한다 · 상태 done · 커밋 06ecb57 · 리뷰 1라운드
- [x] AU-34 토큰 인증이 거부한 401 에 `WWW-Authenticate` 를 싣고 낡은 문장을 고친다 · 상태 done · 리뷰 1라운드·짧은 재리뷰 1회
- [x] AU-35 Refresh Token 을 JWT 가 아닌 난수로 발급하고 재발급은 저장값으로 판정한다 · 상태 done · 리뷰 1라운드·짧은 재리뷰 1회
- [x] AU-36 재발급·로그아웃은 ASCII 밖 글자가 든 Refresh Token 을 DB 에 보내지 않는다 · 상태 done · 리뷰 1라운드
- [x] AU-37 인자 해석이 `iss` 가 계약값이 아닌 토큰을 401 `A002` 로 거부한다 · 상태 done · 리뷰 1라운드·짧은 재리뷰 1회

## 선행 조건

AU-01을 시작하기 전에 아래가 준비되어야 한다. 준비되지 않았으면 `blocked`로 두고 보고한다.

- [x] **`D-01`(정본 개정)이 `done`이다** (`sp-docs/docs/checklist.md`)
- [x] MySQL 8.0 로컬 설치, `SET PERSIST time_zone='+09:00'` (`sp-docs/tech-stack.md` §4.1)
- [x] `sp_auth` 스키마 생성 (`sp-docs/tech-stack.md` §4.1)
- [x] `application-local.yml` 생성하고 MySQL 비밀번호·개인키 경로 기입 (`sp-docs/tech-stack.md` §4.3.1)
- [x] RSA 키 페어 생성, `private.pem`을 `~/keys/sp/`에 배치 (`sp-docs/tech-stack.md` §4.2)
- [x] `.gitignore`에 비밀 값 항목 등록 — AU-01에서 빌드 산출물을 추가한다
- [x] 문서 저장소 클론 (`../sp-docs`)

**`private.pem`을 저장소 안에 두지 않는다.** `.gitignore`에 넣더라도 실수 한 번이면 이력에 남는다.
