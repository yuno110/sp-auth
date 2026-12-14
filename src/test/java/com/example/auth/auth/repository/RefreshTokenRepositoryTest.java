package com.example.auth.auth.repository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.auth.account.entity.Account;
import com.example.auth.account.entity.Role;
import com.example.auth.auth.entity.RefreshToken;
import com.example.auth.global.config.JpaConfig;
import com.example.auth.global.config.JwtConfig;
import com.example.auth.global.security.JwtTokenProvider;
import com.example.auth.support.TestRsaKeys;
import jakarta.persistence.Column;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.test.autoconfigure.orm.jpa.TestEntityManager;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * sp-docs/plan/phase1.md §4 의 AU-03 "검증" 표 중 refresh_token 쪽과, AU-03R(토큰 컬럼 폭 정정)의
 * "검증" 표를 테스트로 옮긴 것이다.
 *
 * <p><b>핵심이 둘이다.</b>
 *
 * <ol>
 * <li>{@code 삭제된_행에_회전하면_0행이고_되살아나지_않는다} — 재현 순서는
 * sp-docs/requirements/member.md §6 에 있다. 회전이 조건부 UPDATE 가 아니라
 * "조회 → 삭제 → INSERT" 면 깨진다. 탈퇴로 지운 행이 되살아나 탈퇴한 계정이 14일간 토큰을
 * 갱신할 수 있게 된다.
 * <li>{@code 저장_후_조회}·{@code 컬럼_폭_경계} — <b>AU-03R 이 고친 결함의 회귀 테스트다.</b>
 * 이전 픽스처는 {@code "old.refresh.token"} 같은 17자여서 컬럼이 512자여도 통과했고, 그때 발급하던
 * 토큰(JWT, 541~557자)이 들어가는 첫 지점은 세 항목 뒤인 AU-06 이었다
 * (sp-docs/conventions.md §9.2).
 * </ol>
 *
 * <p><b>토큰 픽스처를 실제 길이로 만든다.</b> 길이의 근거는 sp-docs/domain-model.md §2.2 의
 * 측정표다. 지금 발급되는 Refresh Token 은 JWT 가 아닌 43자 난수이고(sp-docs/api-contract.md §2.1) 발급 경로로
 * 만든다. 폭 1024 는 그 전의 JWT 를 담으려고 잡은 값이고 그대로다 — 그 전에 저장된 JWT 꼴의 값이 남는다
 * (sp-docs/domain-model.md §2.2 의 블록인용). 그래서 그 길이(557자)와 898자(4096비트 키 투영)·1025자(제약 확인)는
 * 같은 문자 집합·모양으로 조립한다.
 *
 * <p>{@code replace = NONE} 이 필요한 이유는 sp-docs/tech-stack.md §5.2 에 있다.
 * {@code refresh_token} 에는 감사 컬럼이 없지만 FK 대상인 {@code account} 를 만들려면
 * {@code @EnableJpaAuditing} 이 필요하므로 {@code JpaConfig} 를 직접 올린다
 * (sp-docs/conventions.md §9.3).
 *
 * <p>{@code JwtConfig}·{@code JwtTokenProvider} 를 함께 올리는 것은 <b>발급 경로가 만든 값</b>으로
 * 저장을 확인하기 위해서다. 개인키는 테스트가 실행 시점에 만든다({@link TestRsaKeys}) —
 * 저장소에 두지 않는다.
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({JpaConfig.class, JwtConfig.class, JwtTokenProvider.class})
@ActiveProfiles("test")
class RefreshTokenRepositoryTest {

	/** sp-docs/domain-model.md §2.2 측정표: AU-35 전에 발급하던 Refresh Token(JWT) 길이의 상한. 그 값이 남은 행이 이 길이다. */
	private static final int MAX_JWT_LENGTH = 557;

	/** sp-docs/api-contract.md §2.1: 지금 발급하는 Refresh Token 은 32바이트 난수의 base64url(패딩 없음) 43자다. */
	private static final String REFRESH_TOKEN_FORM = "[A-Za-z0-9_-]{43}";

	/** sp-docs/domain-model.md §7 의 D-57 문단 — {@code V10} 의 두 문장과 그 순서. */
	private static final List<String> V10_STATEMENTS = List.of(
			"ALTER TABLE refresh_token CONVERT TO CHARACTER SET ascii COLLATE ascii_bin",
			"CREATE INDEX idx_refresh_token_previous_token ON refresh_token (previous_token)");

	/** 같은 표: 키를 4096비트로 회전하면 서명이 683자가 되어 토큰이 약 898자가 된다. */
	private static final int FOUR_K_KEY_LENGTH = 898;

	/** 같은 표: 확정된 컬럼 폭. */
	private static final int COLUMN_LENGTH = 1024;

	private static final String OLD_TOKEN = jwtShapedToken("old", MAX_JWT_LENGTH);
	private static final String NEW_TOKEN = jwtShapedToken("new", MAX_JWT_LENGTH);
	private static final String OTHERS_TOKEN = jwtShapedToken("others", MAX_JWT_LENGTH);

	private static final LocalDateTime OLD_EXPIRES_AT = LocalDateTime.of(2026, 10, 13, 9, 0, 0);
	private static final LocalDateTime NEW_EXPIRES_AT = LocalDateTime.of(2026, 10, 20, 9, 0, 0);

	/** 마이크로초까지 있는 회전 시각. {@code DATETIME(6)} 이 그 자리까지 담는지 함께 본다. */
	private static final LocalDateTime ROTATED_AT = LocalDateTime.of(2026, 10, 6, 9, 0, 0, 123_456_000);

	@DynamicPropertySource
	static void jwtPrivateKey(DynamicPropertyRegistry registry) {
		TestRsaKeys.registerPrivateKeyLocation(registry);
	}

	@Autowired
	private TestEntityManager em;

	@Autowired
	private RefreshTokenRepository refreshTokenRepository;

	@Autowired
	private JwtTokenProvider jwtTokenProvider;

	@Test
	@DisplayName("저장 후 조회하면 모든 필드가 일치한다")
	void 저장_후_조회() {
		Long accountId = persistAccount("store@example.com");

		RefreshToken saved = refreshTokenRepository.saveAndFlush(refreshToken(accountId, OLD_TOKEN, OLD_EXPIRES_AT));
		em.clear();

		RefreshToken found = refreshTokenRepository.findById(saved.getId()).orElseThrow();
		assertThat(found.getAccountId()).isEqualTo(accountId);
		assertThat(found.getToken()).isEqualTo(OLD_TOKEN).hasSize(MAX_JWT_LENGTH);
		assertThat(found.getExpiresAt()).isEqualTo(OLD_EXPIRES_AT);
	}

	/**
	 * 발급 경로가 만든 값을 그대로 저장한다 — 꼴을 손으로 적지 않으므로 발급 규칙이 바뀌면 이 테스트가 먼저 깨진다
	 * (sp-docs/conventions.md §9.2). 앞 판의 이 테스트는 발급한 Refresh Token 의 길이를 그때의 JWT 측정표(541~557자)로
	 * 봤다 — AU-35 뒤로 Refresh Token 은 43자 난수다 (sp-docs/api-contract.md §2.1).
	 */
	@Test
	@DisplayName("실제 발급 경로가 만든 Refresh Token 이 그대로 저장되고 왕복한다")
	void 실제_발급_토큰이_그대로_저장된다() {
		Long accountId = persistAccount("issued@example.com");
		String issued = jwtTokenProvider.issue(accountId, Role.USER).refreshToken();

		assertThat(issued)
				.as("sp-docs/api-contract.md §2.1: 32바이트 난수의 base64url(패딩 없음) 43자 — JWT 가 아니라 점이 없다")
				.matches(REFRESH_TOKEN_FORM);

		RefreshToken saved = refreshTokenRepository.saveAndFlush(refreshToken(accountId, issued, OLD_EXPIRES_AT));
		em.clear();

		assertThat(refreshTokenRepository.findById(saved.getId()).orElseThrow().getToken())
				.as("잘리거나 바뀌지 않는다")
				.isEqualTo(issued);
	}

	@Test
	@DisplayName("898자 토큰도 저장된다 — 키를 4096비트로 회전해도 들어간다")
	void 키를_4096비트로_회전해도_들어간다() {
		Long accountId = persistAccount("rsa4096@example.com");
		String token = jwtShapedToken("rsa4096", FOUR_K_KEY_LENGTH);

		RefreshToken saved = refreshTokenRepository.saveAndFlush(refreshToken(accountId, token, OLD_EXPIRES_AT));
		em.clear();

		assertThat(refreshTokenRepository.findById(saved.getId()).orElseThrow().getToken())
				.as("768자로 잡으면 이 케이스에서 또 막힌다 (sp-docs/domain-model.md §2.2)")
				.isEqualTo(token);
	}

	/** 폭이 실제로 1024 인지 경계로 본다. 1024 가 들어가고 1025 가 거부되어야 둘 다 성립한다. */
	@Test
	@DisplayName("1024자는 들어가고 1025자는 거부된다 — 길이 제약이 실재한다")
	void 컬럼_폭_경계() {
		Long accountId = persistAccount("boundary@example.com");

		refreshTokenRepository.saveAndFlush(
				refreshToken(accountId, jwtShapedToken("fits", COLUMN_LENGTH), OLD_EXPIRES_AT));
		em.clear();

		Long other = persistAccount("over@example.com");
		RefreshToken tooLong = refreshToken(other, jwtShapedToken("over", COLUMN_LENGTH + 1), OLD_EXPIRES_AT);

		assertThatThrownBy(() -> refreshTokenRepository.saveAndFlush(tooLong))
				.as("제약이 없으면 조용히 잘린다")
				.isInstanceOf(DataIntegrityViolationException.class);
	}

	/**
	 * {@code V2} 를 고치지 않고 {@code V4} 를 더했으므로 이력에 {@code V1}~{@code V4} 가 모두 남아야 한다
	 * (sp-docs/plan/phase1.md §2.4). 단언은 뒤에 더한 {@code V5}·{@code V9}·{@code V10} 도 본다. 체크섬이 어긋나면 컨텍스트가
	 * 기동하지 못해 이 테스트는 실행조차 되지 않는다 — {@code ddl-auto: validate} 통과도 같다.
	 *
	 * <p><b>{@code V9} 는 이 이력으로만 보인다</b> (sp-docs/plan/phase2-auth-member.md AU-32). 표의
	 * 콜레이션을 적는 파일인데 H2 는 그 문장을 읽고 아무것도 하지 않는다 (sp-docs/domain-model.md §7).
	 * 파일 이름이 Flyway 의 꼴을 어기면 Flyway 가 그 파일을 건너뛰고 기동은 성공한다. 포함으로 보므로
	 * 뒤에 버전이 늘어도 깨지지 않는다. {@code V10} 의 콜레이션도 H2 가 버린다 — 그 문장은 {@link #V10_파일의_문장} 이,
	 * 인덱스는 {@link #V10_이_previous_token_의_인덱스를_만든다} 가 본다 (같은 계획 AU-35).
	 *
	 * <p>엔티티의 {@code length} 와 실제 컬럼 폭을 함께 본다. <b>Hibernate 의 {@code validate} 는
	 * 길이를 비교하지 않으므로</b> 둘이 어긋나도 기동은 성공한다.
	 */
	@Test
	@DisplayName("Flyway 가 V1~V5·V9·V10 을 적용했고 엔티티의 length 가 실제 컬럼 폭과 같다")
	void 마이그레이션과_엔티티가_일치한다() throws Exception {
		List<?> applied = em.getEntityManager()
				.createNativeQuery("select version from flyway_schema_history "
						+ "where success = true order by installed_rank")
				.getResultList();

		assertThat(applied).map(String::valueOf).contains("1", "2", "3", "4", "5");
		assertThat(applied).map(String::valueOf)
				.as("V9 가 성공으로 적용됐다 — 이름이 V<버전>__<설명>.sql 꼴을 어기면 Flyway 는 그 파일을 건너뛴다")
				.contains("9");
		assertThat(applied).map(String::valueOf)
				.as("V10 이 성공으로 적용됐다 (sp-docs/plan/phase2-auth-member.md §2)")
				.contains("10");

		Number width = (Number) em.getEntityManager()
				.createNativeQuery("select character_maximum_length from information_schema.columns "
						+ "where table_name = 'refresh_token' and column_name = 'token'")
				.getSingleResult();
		assertThat(width.intValue()).isEqualTo(COLUMN_LENGTH);

		int declared = RefreshToken.class.getDeclaredField("token").getAnnotation(Column.class).length();
		assertThat(declared)
				.as("엔티티와 마이그레이션이 어긋나도 validate 는 통과한다. 여기서 막는다")
				.isEqualTo(width.intValue());
	}

	/**
	 * {@code V10} 의 문장 (sp-docs/domain-model.md §7 의 D-57 문단) — 두 토큰 열을 이진 콜레이션으로 바꾸는 문장과
	 * {@code previous_token} 의 인덱스를 만드는 문장이 그 순서로 있다. <b>H2 는 콜레이션을 버려 DB 로는 볼 수 없어</b> 클래스패스의
	 * 파일을 읽는다. 주석을 빼고 견준다 — 머리 주석이 같은 낱말을 적어도 문장이 빠지면 빨개진다.
	 */
	@Test
	@DisplayName("V10 파일의 문장은 두 토큰 열을 ascii_bin 으로 바꾸는 문장과 idx_refresh_token_previous_token 을 만드는 문장이고 그 순서다")
	void V10_파일의_문장() throws Exception {
		ClassPathResource file = new ClassPathResource("db/migration/V10__refresh_token_exact_lookup.sql");
		assertThat(file.exists()).as("클래스패스의 db/migration 에 V10 파일이 있다").isTrue();

		String withoutComments = file.getContentAsString(StandardCharsets.UTF_8).replaceAll("--[^\n]*", "");
		List<String> statements = Arrays.stream(withoutComments.split(";"))
				.map(statement -> statement.strip().replaceAll("\\s+", " "))
				.filter(statement -> !statement.isEmpty())
				.toList();

		assertThat(statements).containsExactlyElementsOf(V10_STATEMENTS);
	}

	/**
	 * {@code V10} 의 인덱스 (sp-docs/domain-model.md §2.3) — 재발급이 직전 토큰으로도 행을 찾는다
	 * (sp-docs/requirements/member.md §6.0). 그 인덱스가 {@code previous_token} 하나에 걸렸는지 본다.
	 */
	@Test
	@DisplayName("V10 이 refresh_token(previous_token) 에 idx_refresh_token_previous_token 을 만들었다")
	void V10_이_previous_token_의_인덱스를_만든다() {
		List<?> columns = em.getEntityManager()
				.createNativeQuery("select column_name from information_schema.index_columns "
						+ "where table_name = 'refresh_token' and index_name = 'idx_refresh_token_previous_token' "
						+ "order by ordinal_position")
				.getResultList();

		assertThat(columns).map(String::valueOf).containsExactly("previous_token");
	}

	/**
	 * {@code V5} 가 더한 두 컬럼 (sp-docs/domain-model.md §2.2). <b>H2 에서 본 것이다</b> — 실 MySQL
	 * 의 문자셋은 H2 가 보여주지 않으므로 로컬 기동 뒤 {@code information_schema} 로 따로 본다.
	 */
	@Test
	@DisplayName("V5 의 previous_token 은 token 과 같은 폭이고 rotated_at 은 마이크로초 정밀도이며 둘 다 NULL 을 허용한다")
	void V5_컬럼() throws Exception {
		Object[] previous = (Object[]) em.getEntityManager()
				.createNativeQuery("select character_maximum_length, is_nullable from information_schema.columns "
						+ "where table_name = 'refresh_token' and column_name = 'previous_token'")
				.getSingleResult();
		assertThat(((Number) previous[0]).intValue()).isEqualTo(COLUMN_LENGTH);
		assertThat(previous[1]).isEqualTo("YES");
		assertThat(RefreshToken.class.getDeclaredField("previousToken").getAnnotation(Column.class).length())
				.isEqualTo(COLUMN_LENGTH);

		Object[] rotated = (Object[]) em.getEntityManager()
				.createNativeQuery("select datetime_precision, is_nullable from information_schema.columns "
						+ "where table_name = 'refresh_token' and column_name = 'rotated_at'")
				.getSingleResult();
		assertThat(((Number) rotated[0]).intValue()).isEqualTo(6);
		assertThat(rotated[1]).isEqualTo("YES");
	}

	@Test
	@DisplayName("같은 account_id 로 두 행을 저장하면 DataIntegrityViolationException 이 난다")
	void account_id_중복() {
		Long accountId = persistAccount("one-row@example.com");
		refreshTokenRepository.saveAndFlush(refreshToken(accountId, OLD_TOKEN, OLD_EXPIRES_AT));
		RefreshToken second = refreshToken(accountId, NEW_TOKEN, NEW_EXPIRES_AT);

		assertThatThrownBy(() -> refreshTokenRepository.saveAndFlush(second))
				.isInstanceOf(DataIntegrityViolationException.class);
	}

	/** {@code V4} 가 폭을 바꾼 뒤에도 {@code uk_refresh_token} 이 남아 있는지 함께 본다. */
	@Test
	@DisplayName("같은 token 으로 두 행을 저장하면 DataIntegrityViolationException 이 난다")
	void token_중복() {
		Long first = persistAccount("token-a@example.com");
		Long second = persistAccount("token-b@example.com");
		refreshTokenRepository.saveAndFlush(refreshToken(first, OLD_TOKEN, OLD_EXPIRES_AT));
		RefreshToken sameToken = refreshToken(second, OLD_TOKEN, NEW_EXPIRES_AT);

		assertThatThrownBy(() -> refreshTokenRepository.saveAndFlush(sameToken))
				.isInstanceOf(DataIntegrityViolationException.class);
	}

	@Test
	@DisplayName("저장값과 일치하는 토큰으로 회전하면 1행이 갱신된다")
	void 정상_회전() {
		Long accountId = persistAccount("rotate@example.com");
		refreshTokenRepository.saveAndFlush(refreshToken(accountId, OLD_TOKEN, OLD_EXPIRES_AT));

		int affected = refreshTokenRepository.rotate(accountId, OLD_TOKEN, NEW_TOKEN, NEW_EXPIRES_AT, ROTATED_AT);

		assertThat(affected).isOne();
		RefreshToken found = refreshTokenRepository.findByAccountId(accountId).orElseThrow();
		assertThat(found.getToken()).isEqualTo(NEW_TOKEN);
		assertThat(found.getExpiresAt()).isEqualTo(NEW_EXPIRES_AT);
		assertThat(found.getPreviousToken())
				.as("같은 UPDATE 가 직전 토큰에 제시된 토큰을 쓴다 (sp-docs/requirements/member.md §6.3)")
				.isEqualTo(OLD_TOKEN);
		assertThat(found.getRotatedAt()).isEqualTo(ROTATED_AT);
	}

	@Test
	@DisplayName("이미 삭제된 행에 회전을 시도하면 0행이고 행이 되살아나지 않는다")
	void 삭제된_행에_회전하면_0행이고_되살아나지_않는다() {
		// R1) 재발급이 RefreshToken 을 읽었다 — 존재하고 계정도 활성이었다
		Long accountId = persistAccount("race@example.com");
		refreshTokenRepository.saveAndFlush(refreshToken(accountId, OLD_TOKEN, OLD_EXPIRES_AT));
		em.clear();

		// D1) 그 사이 탈퇴가 account.deleted = true 와 RefreshToken 삭제를 커밋했다
		refreshTokenRepository.deleteByAccountId(accountId);
		em.flush();
		em.clear();

		// R2) 재발급이 옛 토큰으로 회전을 시도한다
		int affected = refreshTokenRepository.rotate(accountId, OLD_TOKEN, NEW_TOKEN, NEW_EXPIRES_AT, ROTATED_AT);

		assertThat(affected)
				.as("0행이어야 실패로 처리된다. 1행이면 지운 행이 되살아났다는 뜻이다")
				.isZero();
		assertThat(refreshTokenRepository.findByAccountId(accountId))
				.as("삭제한 행이 되살아나지 않는다")
				.isEmpty();
		assertThat(refreshTokenRepository.count()).isZero();
	}

	@Test
	@DisplayName("저장값과 다른 토큰으로 회전하면 0행이고 저장값이 그대로다")
	void 저장값과_다른_토큰으로_회전() {
		Long accountId = persistAccount("stale@example.com");
		refreshTokenRepository.saveAndFlush(refreshToken(accountId, OLD_TOKEN, OLD_EXPIRES_AT));
		em.clear();

		int affected = refreshTokenRepository.rotate(accountId, OTHERS_TOKEN, NEW_TOKEN, NEW_EXPIRES_AT, ROTATED_AT);

		assertThat(affected).isZero();
		RefreshToken found = refreshTokenRepository.findByAccountId(accountId).orElseThrow();
		assertThat(found.getToken()).isEqualTo(OLD_TOKEN);
		assertThat(found.getExpiresAt()).isEqualTo(OLD_EXPIRES_AT);
		assertThat(found.getPreviousToken()).isNull();
		assertThat(found.getRotatedAt()).isNull();
	}

	/**
	 * sp-docs/plan/phase1.md §4 AU-07 검증표의 "값이 같은 토큰으로 회전" 행이다.
	 *
	 * <p>Refresh Token 이 JWT 이던 때는 이것이 실제로 일어났다 — 같은 계정이 같은 초에 두 번 발급받으면 토큰 문자열이
	 * 같아 재발급이 <b>저장값과 같은 값으로</b> 회전했다 (sp-docs/requirements/member.md §6.2). AU-35 뒤로 Refresh Token 은
	 * 난수라 일어나지 않을 것으로 본다(§6.1 의 추론). 그래도 아래 판정과 그 규칙은 그대로다 (§6.1).
	 *
	 * <p><b>"0행이면 회전 실패" 판정이 드라이버가 found rows 를 돌려주는 데 의존한다</b> (정본 §6.1 의
	 * 측정표). MySQL(Connector/J 기본)과 H2 는 값이 바뀌지 않아도 1을 돌려주므로 정당한 재발급이
	 * 통과한다. {@code useAffectedRows=true} 를 JDBC URL 에 넣으면 <b>변경된</b> 행을 돌려주므로
	 * 0행이 되어 이 재발급이 거부된다 — 그래서 그 플래그를 쓰지 않는다.
	 *
	 * <p>{@code expires_at} 까지 같은 값으로 쓴다. <b>어느 컬럼도 바뀌지 않는 회전</b>이 found
	 * rows 의존을 드러내는 가장 엄격한 형태다 — 실제 재발급은 토큰이 같아도 {@code expires_at}
	 * 이 밀리초만큼 움직이므로 이보다 느슨하다.
	 */
	@Test
	@DisplayName("값이 같은 토큰으로 회전해도 1행이다 — found rows 에 의존하는 판정이다")
	void 값이_같은_회전도_1행이다() {
		Long accountId = persistAccount("same-value@example.com");
		refreshTokenRepository.saveAndFlush(refreshToken(accountId, OLD_TOKEN, OLD_EXPIRES_AT));
		em.clear();

		int affected = refreshTokenRepository.rotate(accountId, OLD_TOKEN, OLD_TOKEN, OLD_EXPIRES_AT, ROTATED_AT);

		assertThat(affected)
				.as("0행이면 JDBC URL 에 useAffectedRows=true 가 들어온 것이다 "
						+ "(sp-docs/requirements/member.md §6.1)")
				.isOne();
		RefreshToken found = refreshTokenRepository.findByAccountId(accountId).orElseThrow();
		assertThat(found.getToken()).isEqualTo(OLD_TOKEN);
		assertThat(found.getExpiresAt()).isEqualTo(OLD_EXPIRES_AT);
	}

	/**
	 * 위 테스트의 전제를 설정 쪽에서 고정한다 (sp-docs/plan/phase1.md §4 AU-07 완료 기준).
	 *
	 * <p><b>테스트는 H2 로 도므로 이 플래그가 들어와도 깨지지 않는다</b> — MySQL 전용 설정이다.
	 * 그래서 동작이 아니라 커밋되는 설정 파일을 직접 본다. 운영·로컬은 {@code DB_URL} 로 덮을 수
	 * 있으므로 여기서 보는 것은 저장소에 들어 있는 기본값이다.
	 */
	@Test
	@DisplayName("application.yml 의 JDBC URL 에 useAffectedRows 가 없다")
	void 기본_JDBC_URL_에_useAffectedRows_가_없다() throws Exception {
		String applicationYml = new ClassPathResource("application.yml")
				.getContentAsString(StandardCharsets.UTF_8);

		assertThat(applicationYml)
				.as("useAffectedRows=true 는 변경된 행을 돌려주므로 값이 같은 회전이 0행이 되어 "
						+ "정당한 재발급이 거부된다 (sp-docs/requirements/member.md §6.1)")
				.doesNotContain("useAffectedRows");
	}

	/**
	 * 로그아웃의 조건부 DELETE (sp-docs/requirements/member.md §6.4). 대조가 삭제의 조건이다 —
	 * 그 계정의 행이고, 저장된 토큰이나 직전 토큰이 제시값과 같을 때만 지운다.
	 */
	@Test
	@DisplayName("deleteSession 은 그 계정의 행을 저장된 토큰이나 직전 토큰이 같을 때만 지운다")
	void 세션_삭제() {
		Long accountId = persistAccount("session@example.com");
		Long othersId = persistAccount("session-others@example.com");
		refreshTokenRepository.saveAndFlush(refreshToken(accountId, OLD_TOKEN, OLD_EXPIRES_AT));
		refreshTokenRepository.saveAndFlush(refreshToken(othersId, OTHERS_TOKEN, OLD_EXPIRES_AT));
		refreshTokenRepository.rotate(accountId, OLD_TOKEN, NEW_TOKEN, NEW_EXPIRES_AT, ROTATED_AT);
		em.clear();

		assertThat(refreshTokenRepository.deleteSession(accountId, OTHERS_TOKEN))
				.as("다른 계정의 저장값과 같아도 이 계정의 행과 맞지 않으면 지우지 않는다")
				.isZero();
		assertThat(refreshTokenRepository.deleteSession(othersId, NEW_TOKEN))
				.as("다른 계정의 sub 로는 이 계정의 행을 지우지 않는다")
				.isZero();
		assertThat(refreshTokenRepository.count()).isEqualTo(2);

		assertThat(refreshTokenRepository.deleteSession(accountId, OLD_TOKEN))
				.as("직전 토큰이 맞으면 지운다")
				.isOne();
		assertThat(refreshTokenRepository.findByAccountId(accountId)).isEmpty();

		assertThat(refreshTokenRepository.deleteSession(othersId, OTHERS_TOKEN))
				.as("저장된 토큰이 맞으면 지운다")
				.isOne();
		assertThat(refreshTokenRepository.count()).isZero();
	}

	@Test
	@DisplayName("deleteByAccountId 는 그 계정의 행을 지운다")
	void 계정별_삭제() {
		Long accountId = persistAccount("logout@example.com");
		refreshTokenRepository.saveAndFlush(refreshToken(accountId, OLD_TOKEN, OLD_EXPIRES_AT));
		em.clear();

		refreshTokenRepository.deleteByAccountId(accountId);
		em.flush();
		em.clear();

		assertThat(refreshTokenRepository.findByAccountId(accountId)).isEmpty();
	}

	private Long persistAccount(String email) {
		return em.persistAndFlush(Account.builder()
				.email(email)
				.password("test-not-a-hash-encoded-password")
				.build()).getId();
	}

	private RefreshToken refreshToken(Long accountId, String token, LocalDateTime expiresAt) {
		return RefreshToken.builder()
				.accountId(accountId)
				.token(token)
				.expiresAt(expiresAt)
				.build();
	}

	/**
	 * AU-35 전에 발급하던 Refresh Token(JWT)과 같은 모양·문자 집합의 {@code length} 자 문자열. base64url 문자와 점 2개로만
	 * 이뤄진다 — 그 토큰이 그랬다. 그 전에 저장된 값이 남은 행을 이 모양으로 만든다.
	 *
	 * <p>{@code marker} 는 {@code uk_refresh_token} 때문에 값을 서로 다르게 만드는 용도다.
	 */
	private static String jwtShapedToken(String marker, int length) {
		// 점 2개를 뺀 길이를 marker + 채움 문자로 만든다
		String body = marker + "x".repeat(length - 2 - marker.length());
		// 점의 위치를 그 JWT 의 header·payload 경계에 맞춘다 (90, 그다음 107)
		return body.substring(0, 90) + "." + body.substring(90, 197) + "." + body.substring(197);
	}

}
