-- 정본: sp-docs/domain-model.md §7 (문장), sp-docs/tech-stack.md §4.1 (까닭과 이미 깔린 DB 에서 하는 일)
-- 버전 번호는 계획이 배정했다 (sp-docs/plan/phase2-auth-member.md §2, D-41)
--
-- auth 가 utf8mb4 로 만든 표마다 콜레이션을 적는다. 앞 파일들의 표 선언은 문자셋만 적었다
-- (V1·V7·V8 의 DEFAULT CHARSET = utf8mb4). 그래서 표는 스키마(CREATE DATABASE)의 콜레이션이 아니라
-- 서버의 default_collation_for_utf8mb4 를 받았다. 로그인의 계정 조회와 login_attempt 의 키가 그
-- 콜레이션으로 이메일을 비교하므로(sp-docs/domain-model.md §2.5) 서버의 기본이 다른 곳에 깔면 그
-- 비교가 달라질 수 있었다. 아래 문장은 COLLATE 를 적어 값을 정한다 — COLLATE 를 빼면 다시 서버의
-- 기본을 받는다 (sp-docs/domain-model.md §7).
--
-- V8 의 주석(:13~:14)이 적은 「어느 콜레이션이 되는지는 서버 설정이 정하므로」 를 이 파일이
-- 바로잡는다. 이 파일 뒤로는 account.email 과 login_attempt.email_key 의 콜레이션을 마이그레이션이
-- 같은 값으로 정한다 (sp-docs/domain-model.md §2.5). V8 은 고치지 않는다 — 이미 적용된 파일이고
-- Flyway 의 체크섬은 주석 줄까지 센다 (sp-docs/plan/phase1.md §2.4·D-41).
--
-- refresh_token 은 넣지 않는다. V4 가 ascii 로 바꾼 표다 — utf8mb4 로 돌아가면 uk_refresh_token 의
-- 키(token VARCHAR(1024))가 InnoDB 의 인덱스 키 한계 3072 바이트를 넘는다 (sp-docs/domain-model.md §2.2).
-- flyway_schema_history 도 넣지 않는다. auth 의 마이그레이션이 아니라 Flyway 가 만든 표다.
--
-- 세 문장을 한 파일에 둔다. 중간에 실패해 앞 문장이 남아도 처음부터 다시 돌리면 결과가 같다
-- (sp-docs/plan/phase2-auth-member.md §2). 이미 깔린 DB 에서 하는 일과 실패한 뒤 Flyway 의 repair 로
-- 다시 돌리는 법은 sp-docs/tech-stack.md §4.1 에 있다.
--
-- H2(테스트, MySQL 모드)에서는 아무것도 하지 않는다. H2 는 이 문장을 읽고 버린다 — 표가 있는지도
-- 보지 않고 콜레이션도 바꾸지 않는다. 그래서 테스트는 이 버전이 flyway_schema_history 에 성공으로
-- 남았는지만 본다. CHARACTER SET 을 CHARSET 으로 줄이면 H2 가 구문 오류를 낸다 (sp-docs/domain-model.md §7).
ALTER TABLE account CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE account_token CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
ALTER TABLE login_attempt CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
