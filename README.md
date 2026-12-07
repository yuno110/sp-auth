# auth-service

계정과 인증을 담당하는 마이크로서비스. **JWT를 발급하는 유일한 주체다.**

| 항목 | 값 |
| --- | --- |
| 포트 | 8083 |
| 데이터베이스 | `sp_auth` (MySQL 8.0) |
| 소유 테이블 | `sp-docs/domain-model.md` §2 |
| 기본 패키지 | `com.example.auth` |
| JWT 역할 | **발급(서명)** — RS256 RSA **개인키** 보유 |
| 작업 항목 접두어 | `AU-xx` |

## 문서

정본 문서는 별도 저장소에 있다.

```bash
git clone https://github.com/yuno110/sp-docs.git ../sp-docs
```

| 무엇을 찾는가 | 문서 |
| --- | --- |
| 무슨 문서를 읽어야 하나 | `sp-docs/README.md` |
| 지금 할 일 | [`docs/checklist.md`](docs/checklist.md) |
| 작업 항목의 상세 | `sp-docs/plan/phase1.md` §4. 2차 항목(`D-20`이 세웠다)은 `sp-docs/plan/phase2-auth-member.md` |
| 구현·테스트 절차 | `sp-docs/process/dev-workflow.md` |
| 엔드포인트·에러 코드·JWT Claim | `sp-docs/api-contract.md` |
| 엔티티·컬럼 | `sp-docs/domain-model.md` §2 |
| 기능 요구사항 | `sp-docs/requirements/member.md` (담당 열이 `auth`인 것) |
| **왜 서비스가 셋인가** | `sp-docs/adr/0012-auth-as-separate-service.md` |

AI 워커는 [`CLAUDE.md`](CLAUDE.md)를 먼저 읽는다.

## 책임 범위

**계정은 auth가, 프로필(닉네임)은 member가 소유한다.**

| 패키지 | 관심사 | API 경로 |
| --- | --- | --- |
| `auth` | 세션·토큰 행위 — 로그인, 재발급, 로그아웃 | `/api/v1/auth/**` |
| `account` | 계정 리소스 — 생성, 이메일 중복 확인, 조회, 비밀번호, 탈퇴 | `/api/v1/accounts/**` |

두 패키지 사이에 단방향 제약을 두지 않는다. 비밀번호 변경·계정 탈퇴가 `account` 갱신과 `RefreshToken` 삭제를 **한 로컬 트랜잭션**으로 묶어야 하기 때문이다.

## 가입과 탈퇴가 2단계인 이유

계정과 프로필이 다른 서비스에 있으므로 분산 트랜잭션을 피한다. 클라이언트가 순서대로 호출한다.

```
[가입]  1. POST   :8083/api/v1/accounts     계정 생성
        2. POST   :8083/api/v1/auth/login   로그인
        3. POST   :8081/api/v1/members      프로필 등록 (member)

[탈퇴]  1. DELETE :8083/api/v1/accounts/me  계정 탈퇴 (비밀번호 재확인)
        2. DELETE :8081/api/v1/members/me   프로필 탈퇴 (member)
```

**"계정만 있고 프로필이 없는 상태"는 정상이다.** 그 상태에서 로그인·재발급·로그아웃·계정 탈퇴가 모두 된다. 글·댓글 작성만 막힌다.

**탈퇴는 계정이 먼저다.** member는 비밀번호를 갖지 않으므로 프로필을 먼저 지우면 재확인이 구조적으로 불가능해진다. 중간 실패 시에도 계정 먼저 쪽이 아무것도 비가역으로 파괴하지 않는다. 전체 비교는 `sp-docs/adr/0012` §5에 있다.

## 주요 제약

- **`sp_member`·`sp_board`를 조회하지 않는다.** 같은 MySQL 인스턴스에 있어도 크로스 스키마 조인 금지
- **다른 서비스를 호출하지 않는다.** auth는 member·board를 모른다. 호출은 항상 auth 쪽으로 들어온다
- **닉네임을 다루지 않는다.** 닉네임은 member 소유다. 계정에는 이메일·비밀번호·권한만 있다
- **JWT Claim에 `nickname`을 넣지 않는다.** 소유하지 않은 값을 서명하지 않는다
- **로그인·재발급은 `account.deleted = false`를 검사한다.** 검사하지 않으면 탈퇴 계정이 토큰을 계속 갱신한다
- JWT 처리는 Spring Security 표준(`NimbusJwtEncoder`)을 쓴다. 서명 로직을 직접 만들지 않는다
- 시간대는 실행 환경이 정한다. 코드나 `build.gradle`에서 설정하지 않는다 (`sp-docs/adr/0011`)

## 로컬 실행

**1차는 Docker를 사용하지 않는다.** MySQL은 로컬에 직접 설치하고 `gradlew bootRun`으로 띄운다 (`sp-docs/tech-stack.md` §4).

### 1. MySQL — 최초 1회

```sql
CREATE DATABASE sp_auth DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
SET PERSIST time_zone = '+09:00';
```

시간대를 `SET PERSIST`로 두는 이유와 확인 쿼리는 `sp-docs/tech-stack.md` §4.1에 있다. 스키마는 Flyway가 만든다 — `src/main/resources/db/migration`이 유일한 출처이므로 테이블을 손으로 만들지 않는다.

### 2. RSA 키 페어 — 최초 1회

아래 "개인키 배치"를 먼저 끝낸다. **키가 없으면 기동이 실패한다.**

### 3. ADMIN seed 해시 — 최초 1회

`V3`가 ADMIN 계정을 넣을 때 쓸 BCrypt 해시를 만든다. 해시는 Flyway placeholder로 주입하며 저장소에 두지 않는다 (`sp-docs/requirements/member.md` §10.2).

```bash
./gradlew bcrypt -Ppassword=<로컬에서_쓸_관리자_비밀번호>
```

출력된 한 줄을 `application-local.yml`의 `adminPasswordHash`에 넣는다. **운영 해시는 이 값과 달라야 한다.**

### 4. `application-local.yml` — 최초 1회

로컬에서는 환경변수 대신 파일로 준다. 이 파일은 `.gitignore`에 있어 **평문으로 적어도 커밋되지 않는다** (`sp-docs/tech-stack.md` §4.3.1).

```bash
cp src/main/resources/application-local.yml.example src/main/resources/application-local.yml
# 파일을 열어 MySQL 비밀번호 · adminPasswordHash · 개인키 경로를 채운다
```

메일 설정(`spring.mail.*`, `mail.*`)은 템플릿의 Mailpit 값을 그대로 쓴다. **이미 `application-local.yml`이 있으면 템플릿에서 그 줄을 옮긴다** — 메일 설정이 없으면 기동 가드에 걸려 `local`로 뜨지 않는다 (`sp-docs/tech-stack.md` §4.7).

요청 수 제한(`rate-limit.*`)은 템플릿이 한도를 크게 덮는다 (`sp-docs/tech-stack.md` §4.6). 실제 서비스 e2e는 `local`로 띄운 서비스를 한 주소에서 치며 가입·로그인을 여러 번 하므로, `application.yml`의 운영 한도로는 e2e가 스스로 429 `C009`를 맞는다. **이미 `application-local.yml`이 있으면 템플릿의 `rate-limit` 블록을 옮긴다** — 없어도 기동은 되지만 운영 한도로 뜬다. 창·버킷 수는 `application.yml`의 값을 그대로 쓴다. 옮길 줄은 이렇다.

```yaml
rate-limit:
  rules:
    check-email:          { limit: 100000 }
    signup:               { limit: 100000 }
    password-reset-ip:    { limit: 100000 }
    password-reset-email: { limit: 100000 }
    verification-ip:      { limit: 100000 }
    verification-email:   { limit: 100000 }
    login:                { limit: 100000 }
```

이 덮음 때문에 e2e는 제한을 검증하지 않는다. 제한은 서비스의 테스트가 시계를 움직여 본다.

### 5. Mailpit — 로컬의 SMTP

로컬은 Mailpit으로 메일을 받는다 (`sp-docs/tech-stack.md` §4.7.1). **Docker 없이 실행 파일 하나다.** 버전은 **v1.33.1**로 고정한다 — 템플릿(`application-local.yml.example`)의 주석과 같다.

1. https://github.com/axllent/mailpit/releases/tag/v1.33.1 에서 운영체제에 맞는 파일을 받아 푼다 (Windows는 `mailpit-windows-amd64.zip`)
2. 인자 없이 실행한다 — SMTP `localhost:1025`, 웹 화면·API `localhost:8025`. 포트가 Mailpit의 기본값이고, 인자 없이 띄운 Mailpit은 모든 인터페이스에 열렸다 (WSL에서 본 것이다 — `sp-docs/tech-stack.md` §4.7.1)

받은 메일은 http://localhost:8025 에서 본다. 인증을 받지 않으므로 `application-local.yml`의 `spring.mail.username`·`password`는 둘 다 빈 값이다.

**Mailpit이 꺼져 있으면 가입은 201이지만 메일이 나가지 않는다** — 발송 실패가 WARN 로그로만 남는다. 로컬에서 가입한 계정이 로그인되지 않으면 Mailpit부터 본다.

### 6. 실행

```bash
./gradlew bootRun --args='--spring.profiles.active=local'
./gradlew test    # 프로파일은 build.gradle 이 test 로 고정한다. 로컬 설정·실제 키를 쓰지 않는다
```

- API 문서: http://localhost:8083/swagger-ui.html (**`prod` 프로파일에서는 404다**)
- 헬스체크: http://localhost:8083/actuator/health — `/actuator`에서 노출되는 것은 이것뿐이다

### 환경변수

`local` 프로파일은 아래를 `application-local.yml`에서 읽는다. 배포 환경에서는 그 파일을 두지 않고 환경변수로 주입한다 (`sp-docs/tech-stack.md` §4.3).

| 환경변수 | 기본값 | 설명 |
| --- | --- | --- |
| `DB_PASSWORD` | **없음** | MySQL 비밀번호. 없으면 `Access denied ... (using password: YES)`로 기동 실패 — 비밀번호가 틀린 것이 아니라 값이 없는 것이다 |
| `JWT_PRIVATE_KEY_LOCATION` | **없음** | 개인키 **경로** (`file:`·`classpath:`). PEM 본문이 아니다. `classpath:`는 `bootRun`·IntelliJ에서만 닿는다 — jar에는 `.pem`·`.p8`·`.key` 개인키를 넣지 않으므로 jar로 띄우며 `classpath:`를 주면 기동이 실패한다 (`sp-docs/security.md` §3) |
| `ADMIN_PASSWORD_HASH` | **없음** | ADMIN seed의 BCrypt 해시. 없으면 마이그레이션 전에 기동이 실패한다 |
| `CORS_ALLOWED_ORIGINS` | **없음** | 허용 오리진 목록(쉼표 구분). 비었거나 `*`가 섞이면 기동 실패 |
| `MAIL_HOST` | **없음** | SMTP 서버. 비었거나 해석되지 않으면 기동 실패. 로컬은 Mailpit `localhost` |
| `MAIL_PORT` | **없음** | SMTP 포트. 규칙은 `MAIL_HOST`와 같다. 로컬은 Mailpit `1025` |
| `MAIL_USERNAME` | **없음** | SMTP 계정. **`prod`는 `MAIL_PASSWORD`와 둘 다 있어야 한다.** 하나만 있으면 어느 프로파일이든 기동 실패. 로컬 Mailpit은 둘 다 빈 값 |
| `MAIL_PASSWORD` | **없음** | SMTP 비밀번호. 규칙은 `MAIL_USERNAME`과 같다 |
| `MAIL_FROM` | **없음** | 보내는 주소. 비었거나 해석되지 않으면 기동 실패 |
| `FRONTEND_BASE_URL` | **없음** | 메일 링크의 기준 주소(화면의 오리진). `http`·`https`의 절대 URL이 아니면 기동 실패 |
| `DB_URL` | `jdbc:mysql://localhost:3306/sp_auth?serverTimezone=Asia/Seoul&characterEncoding=UTF-8` | |
| `DB_USERNAME` | `root` | |

**비밀값과 정책값에는 기본값을 두지 않는다.** 임의 기본값을 두면 그 값이 정해진 정책인지 임시값인지 구분할 수 없고 운영에 그대로 나간다. 없으면 기동이 실패하는 것이 의도된 동작이다.

메일 값은 `MailStartupGuard`가 기동 시점에 본다. `MAIL_HOST`·`MAIL_PORT`·`MAIL_FROM`·`FRONTEND_BASE_URL`은 해석되지 않은 `${…}`도 빈 값도 통과하지 않고, `MAIL_USERNAME`·`MAIL_PASSWORD`는 해석되지 않은 `${…}`가 통과하지 않는다. `prod`는 SMTP에 STARTTLS를 필수로 요구한다(`application-prod.yml`). SMTP 타임아웃(연결 5초·읽기 10초·쓰기 10초)과 발급·발송 대기열 상한(`mail.executor.issue.queue-capacity`·`mail.executor.send.queue-capacity`, 둘 다 100)은 `application.yml`에 값으로 적혀 있다 (`sp-docs/tech-stack.md` §4.7). 옛 키 `mail.executor.queue-capacity` 는 AU-24 부터 읽히지 않으므로, 로컬 설정이나 기동 인자에 있으면 두 키로 옮긴다.

`prod`는 INFO 미만의 로그를 버린다(`logback-spring.xml`의 운영 블록). 그 문턱이 막지 못하는 로그 출력을 켜는 설정 가운데 `sp-docs/conventions.md` §8.2의 가드 표에 걸리는 것이 하나라도 있으면 `LoggingStartupGuard`가 `prod`의 기동을 실패시킨다 — 예를 들어 환경변수 `LOGGING_CONFIG`나 `SPRING_JPA_SHOW_SQL=true`, Connector/J의 진단 속성(`profileSQL` 등)을 붙인 `DB_URL`, 값을 싣는 `-Xlog` 선택(`-Xlog:exceptions=info` 등)을 넣은 `JAVA_TOOL_OPTIONS`다. 표의 키는 값과 무관하게 있으면 걸리지만, Boot의 참·거짓 키는 참이어야 걸린다 — `application-prod.yml`은 `spring.jpa.show-sql`을 거짓으로 적는다. 막는 키와 판정, 꼴은 §8.2가 정본이고, 가드가 막지 않는 길은 남는다(§8.2 「남는 것」). 같은 까닭으로 `MailStartupGuard`는 `prod`에서 `spring.mail.properties.mail.debug`가 참이면 기동을 실패시킨다 — 메일 Session이 SMTP 대화를 로그 설정 밖에 직접 써 문턱이 닿지 않는다.

시간대는 실행 환경이 정한다. 환경변수로 넘길 것은 없고, JVM이 KST가 아니어도 DB 경계는 고정된다 (`sp-docs/tech-stack.md` §6.2).

## 개인키 배치

**이 저장소에 개인키를 두지 않는다.** `.gitignore`에 넣더라도 실수 한 번이면 이력에 남는다. 키 관리 규칙은 `sp-docs/security.md` §3이 정본이다.

1. 키 페어를 만든다 (`sp-docs/tech-stack.md` §4.2). 생성 디렉터리는 저장소 밖이어야 한다

   ```bash
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out private.pem
   openssl rsa -in private.pem -pubout -out public.pem
   ```

2. 개인키를 저장소 밖에 둔다. 현재 쓰는 위치는 `~/keys/sp/private.pem`이다

   ```bash
   mkdir -p ~/keys/sp && mv private.pem ~/keys/sp/
   ```

3. 경로를 `application-local.yml`에 적는다. **키 본문이 아니라 경로다**

   ```yaml
   jwt:
     private-key-location: file:${user.home}/keys/sp/private.pem
   ```

4. 공개키를 `sp-member`·`sp-board`의 `src/main/resources/jwt-public.pem`에 복사한다. 공개키는 커밋해도 된다 — 유출돼도 토큰을 위조할 수 없다

5. 기동해서 확인한다. 경로가 비었거나 파일이 없으면 `IllegalStateException`으로 **기동이 실패한다.** 조용히 넘어가지 않는 것이 의도다

| 키 | 어디에 | 커밋 |
| --- | --- | --- |
| `private.pem` | **저장소 밖.** auth만 갖는다. 경로만 주입한다 | **절대 금지** |
| `public.pem` | `sp-member`·`sp-board`의 `src/main/resources/jwt-public.pem` | 가능 |

**운영 키는 개발 키와 분리한다.** 운영 개인키는 시크릿 저장소에서 파일로 마운트하고 그 경로를 준다.

**공개키 배포 지점이 member·board 두 곳이다.** 두 사본이 같은 키인지는 통합 검증 I-01에서 확인한다. 키를 다시 만들면 기존 토큰이 전부 무효가 되어 재로그인이 필요하다.
