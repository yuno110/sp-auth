-- 정본: sp-docs/domain-model.md §7 (문장과 순서), §2.2·§2.3 (콜레이션과 인덱스의 까닭)
-- 버전 번호는 계획이 배정했다 (sp-docs/plan/phase2-auth-member.md §2, D-57)
--
-- 재발급이 제시된 값으로 행을 찾는다 — token(지금 토큰)이나 previous_token(직전 토큰)이 그 값과 같은 행이다
-- (sp-docs/requirements/member.md §6.0). Refresh Token 이 JWT 가 아닌 난수라 서명도 sub 도 없어 행을 찾을 열쇠가 그 값뿐이다.
--
-- 첫 문장은 두 토큰 열을 이진 콜레이션으로 바꾼다. V4 가 콜레이션을 적지 않아 ascii 의 기본(대소문자를 가리지 않는
-- ascii_general_ci)이었다 — 그대로면 대소문자만 다른 값이 같은 행이 된다 (sp-docs/domain-model.md §2.2). 문자셋은 V4 의
-- ascii 그대로이고 폭도 그대로다. 표 단위로 바꾸는 까닭은 V4 와 같다 — 컬럼 단위 CHARACTER SET 절을 H2(MySQL 모드)가
-- 구문 오류로 거부한다. 끝 공백은 이진 콜레이션도 가리지 않을 것이라 앱이 찾은 행과 바이트로 다시 견준다.
--
-- 둘째 문장은 previous_token 에 인덱스를 만든다. 재발급은 무인증이고 요청 수 제한 밖이라 아무 값에나 표를 훑게 두지
-- 않는다 (sp-docs/domain-model.md §2.2). token 에는 uk_refresh_token 이 있다. V5 의 「두 컬럼에 인덱스를 두지 않는다」 는
-- 재발급이 account_id 로 행을 찾던 때의 것이다 — V5 는 고치지 않는다. 적용된 파일이고 Flyway 의 체크섬은 주석 줄까지 센다
-- (sp-docs/plan/phase1.md §2.4).
--
-- 순서는 정본대로다 — 콜레이션을 먼저 바꾸면 인덱스를 다시 만들지 않는다(정본의 추론). 이미 깔린 DB 에서 첫 문장은 표를
-- 다시 만들 것이다(sp-docs/domain-model.md §2.2 — 정본의 추론). 실패한 뒤 Flyway 의 repair 로 다시 돌리는 법은
-- sp-docs/tech-stack.md §4.1 이 적는다.
--
-- H2(테스트, MySQL 모드)는 첫 문장을 받고 콜레이션을 버린다 — 테스트의 DB 에서는 콜레이션이 보이지 않는다. 그래서 테스트는
-- 이 파일의 문장을 읽어 보고, 인덱스와 이 버전의 성공은 DB 로 본다.
ALTER TABLE refresh_token CONVERT TO CHARACTER SET ascii COLLATE ascii_bin;

CREATE INDEX idx_refresh_token_previous_token ON refresh_token (previous_token);
