package com.example.auth.auth.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.auth.account.entity.Account;
import com.example.auth.account.repository.AccountRepository;
import com.example.auth.account.repository.AccountTokenRepository;
import com.example.auth.auth.entity.RefreshToken;
import com.example.auth.auth.repository.RefreshTokenRepository;
import com.example.auth.support.MutableClock;
import com.example.auth.support.TestRsaKeys;
import com.jayway.jsonpath.JsonPath;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * sp-docs/plan/phase2-auth-member.md AU-35 검증 표의 대소문자 두 줄이다. 재발급은 행을 찾은 뒤 제시값이 그 행의 {@code token}
 * 이나 {@code previous_token} 과 바이트로 같은지 다시 보고, 아니면 401 {@code A002} 다 (sp-docs/requirements/member.md §6.0).
 *
 * <p><b>두 토큰 열을 대소문자를 가리지 않는 타입으로 바꾼 채로 본다.</b> H2 의 {@code VARCHAR} 는 대소문자를 가리고, 이진
 * 콜레이션을 적은 문장은 받되 콜레이션을 버린다 (sp-docs/domain-model.md §7). 기본 열에서는 앱이 다시 보지 않아도 대소문자만
 * 다른 값이 행을 찾지 못해 이 줄이 아무것도 보지 못한다. 그래서 {@code @BeforeEach} 가 두 열을 H2 의
 * {@code VARCHAR_IGNORECASE(1024)}({@code token} 은 {@code NOT NULL})로 바꾼다 — 대소문자를 가리지 않는 콜레이션(V10 전의 두 열은
 * MySQL 의 {@code ascii_general_ci} 다, sp-docs/tech-stack.md §4.1)에서 생길 일이다. 그 열에서는 DB 가 행을 찾고 회전의 조건부
 * UPDATE 도 1행이 되므로 앱의 재확인만이 그 값을 거른다. 각 테스트는 먼저 바꾼 열이 대소문자를 가리지 않는 것을 본다(대조).
 *
 * <p><b>같은 JVM 의 다른 테스트가 같은 H2 를 쓴다</b> (sp-docs/tech-stack.md §5.3). 그래서 {@code @AfterEach} 가 행을 지운 뒤
 * 두 열을 {@code VARCHAR(1024)} 로 되돌리고, 되돌린 표의 열·인덱스·제약이 바꾸기 전과 같은지 본다.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ReissueExactMatchTest {

	private static final String RAW_PASSWORD = "Passw0rd!";

	/** V3 seed 의 계정 (sp-docs/requirements/member.md §10.1). 테스트가 만든 것이 아니다. */
	private static final String ADMIN_EMAIL = "admin@example.com";

	/** 만료 줄이 앱 시계를 멈추는 시각. 시스템 시각과 멀다. 초 단위다 — {@code expires_at} 은 {@code DATETIME} 이다. */
	private static final LocalDateTime T = LocalDateTime.of(2031, 3, 1, 9, 0, 0);

	/** 앱 시계를 바꿔 끼운다. 고정하지 않은 테스트에서는 시스템 시계다 ({@link MutableClock}). */
	private static final MutableClock CLOCK = new MutableClock();

	@DynamicPropertySource
	static void jwtPrivateKey(DynamicPropertyRegistry registry) {
		TestRsaKeys.registerPrivateKeyLocation(registry);
	}

	/** 애플리케이션의 {@code Clock} 빈을 {@link #CLOCK} 로 바꾼다 ({@code ClockConfig}). */
	@TestBean
	private Clock clock;

	static Clock clock() {
		return CLOCK;
	}

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private AccountRepository accountRepository;

	@Autowired
	private RefreshTokenRepository refreshTokenRepository;

	/** 정리가 지운다 — 다른 클래스가 남긴 행이 계정 삭제를 {@code fk_account_token_account} 에 걸지 않게 한다. */
	@Autowired
	private AccountTokenRepository accountTokenRepository;

	@Autowired
	private PasswordEncoder passwordEncoder;

	/** 열을 바꾸고 되돌리며, 대조와 표의 모양을 읽는다. */
	@Autowired
	private JdbcTemplate jdbcTemplate;

	/** Refresh Token 의 수명 — 로그인이 {@code expires_at} 을 앱 시계 + 이 값으로 쓴다 (sp-docs/requirements/member.md §6.0). */
	@Value("${jwt.refresh-token-validity}")
	private Duration refreshTokenValidity;

	/** 바꾸기 전의 표 ({@link #표의_모양}). 되돌린 뒤 이것과 견준다. */
	private List<String> 바꾸기_전;

	@BeforeEach
	void 두_열을_대소문자를_가리지_않게_바꾼다() {
		this.바꾸기_전 = 표의_모양();
		assertThat(this.바꾸기_전)
				.as("전제 — 표의 모양을 읽었다: 두 열이 VARCHAR(1024) 이고 uk_refresh_token 과 그 인덱스가 있다")
				.contains("열 token character varying(1024) NO", "열 previous_token character varying(1024) YES",
						"제약 uk_refresh_token UNIQUE", "인덱스 uk_refresh_token_INDEX(token)");

		this.jdbcTemplate.execute("ALTER TABLE refresh_token ALTER COLUMN token VARCHAR_IGNORECASE(1024) NOT NULL");
		this.jdbcTemplate.execute("ALTER TABLE refresh_token ALTER COLUMN previous_token VARCHAR_IGNORECASE(1024)");
	}

	/**
	 * <b>seed 행은 남긴다</b> — H2 는 테스트 클래스 사이에 공유된다. {@code fk_refresh_token_account}·{@code fk_account_token_account}
	 * 가 있으므로 토큰을 먼저 지운다. 로그인이 {@code login_attempt} 행을 남길 수 있어 그것도 지운다. 행을 지운 뒤에 열을 되돌린다.
	 *
	 * <p>열은 행을 지우다 예외가 나도 되돌린다({@code finally}) — 되돌리지 못하면 같은 H2 를 쓰는 다른 테스트가 대소문자를 가리지
	 * 않는 열에서 돈다.
	 */
	@AfterEach
	void 행을_지우고_되돌린다() {
		try {
			CLOCK.reset();
			this.jdbcTemplate.update("delete from login_attempt");
			this.accountTokenRepository.deleteAllInBatch();
			this.refreshTokenRepository.deleteAll();
			this.refreshTokenRepository.flush();
			this.accountRepository.deleteAll(this.accountRepository.findAll().stream()
					.filter(account -> !ADMIN_EMAIL.equals(account.getEmail()))
					.toList());
		} finally {
			this.jdbcTemplate.execute("ALTER TABLE refresh_token ALTER COLUMN token VARCHAR(1024) NOT NULL");
			this.jdbcTemplate.execute("ALTER TABLE refresh_token ALTER COLUMN previous_token VARCHAR(1024)");
		}
		assertThat(표의_모양())
				.as("되돌린 표가 바꾸기 전과 같다 — 열의 타입·폭·NULL 허용, 인덱스의 열, 제약")
				.isEqualTo(this.바꾸기_전);
	}

	@Test
	@DisplayName("만료된 Refresh Token 의 글자 하나를 대소문자만 바꾼 값으로 재발급하면 401 A002 이고 행이 그대로다")
	void 만료된_토큰의_대소문자만_바꾼_값() throws Exception {
		Account account = 계정을_만든다("au35-case-expired@example.com");
		CLOCK.set(T);
		String 토큰 = 로그인한다("au35-case-expired@example.com");
		LocalDateTime 판정_시각 = T.plus(this.refreshTokenValidity);
		CLOCK.set(판정_시각);
		RefreshToken 전 = 행(account);
		assertThat(전.getExpiresAt())
				.as("전제 — 만료됐다: 판정 시각이 그 행의 expires_at 과 같거나 뒤다")
				.isBeforeOrEqualTo(판정_시각);
		String 바꾼_값 = 대소문자를_바꾼다(토큰);
		바꾼_열이_대소문자를_가리지_않는다(바꾼_값);

		this.mockMvc.perform(reissue(바꾼_값))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"));

		행이_그대로다(account, 전);
	}

	@Test
	@DisplayName("유효한 Refresh Token 의 대소문자만 바꾼 값으로 재발급하면 401 A002 이고 행이 그대로이며 회전하지 않았다")
	void 유효한_토큰의_대소문자만_바꾼_값() throws Exception {
		Account account = 계정을_만든다("au35-case-valid@example.com");
		String 토큰 = 로그인한다("au35-case-valid@example.com");
		RefreshToken 전 = 행(account);
		String 바꾼_값 = 대소문자를_바꾼다(토큰);
		바꾼_열이_대소문자를_가리지_않는다(바꾼_값);

		this.mockMvc.perform(reissue(바꾼_값))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"));

		행이_그대로다(account, 전);
		assertThat(행(account).getRotatedAt()).as("회전하지 않았다").isNull();
	}

	/**
	 * 대조 — 바꾼 열이 대소문자만 다른 그 값으로 그 행을 찾는다. 열을 바꾸지 못했으면 위 두 줄은 기본 열에서처럼 아무것도 보지
	 * 못한다.
	 */
	private void 바꾼_열이_대소문자를_가리지_않는다(String 바꾼_값) {
		assertThat(this.jdbcTemplate.queryForObject(
				"select count(*) from refresh_token where token = ?", Integer.class, 바꾼_값))
				.as("대조 — 대소문자만 다른 값으로 그 행을 찾는다")
				.isOne();
	}

	/** 첫 글자(영문자)의 대소문자만 바꾼다. 나머지는 그대로다. */
	private static String 대소문자를_바꾼다(String token) {
		for (int i = 0; i < token.length(); i++) {
			char c = token.charAt(i);
			if (Character.isLetter(c)) {
				char swapped = Character.isUpperCase(c) ? Character.toLowerCase(c) : Character.toUpperCase(c);
				return token.substring(0, i) + swapped + token.substring(i + 1);
			}
		}
		throw new IllegalStateException("영문자가 없는 토큰이다 — 대소문자를 바꿀 수 없다");
	}

	/**
	 * 그 표의 열(이름·타입·폭·NULL 허용), 인덱스의 열, 제약. 바꾸기 전과 되돌린 뒤를 견주는 데 쓴다. 이름은 H2 가 낸 그대로다
	 * — 테스트 URL 이 소문자로 저장한다 (sp-docs/tech-stack.md §5.3). 다만 H2 가 제약을 받치려고 만든 인덱스의 이름(예:
	 * {@code uk_refresh_token_INDEX_4}·{@code PRIMARY_KEY_4C})은 열의 타입을 바꿀 때 표를 다시 만들며 뒤의 번호가 바뀐다 — 그
	 * 번호를 떼고 견준다. 마이그레이션이 이름을 준 인덱스({@code idx_refresh_token_previous_token})와 제약의 이름은 그대로 견준다.
	 */
	private List<String> 표의_모양() {
		List<String> 모양 = new ArrayList<>(this.jdbcTemplate.query(
				"select column_name, data_type, character_maximum_length, is_nullable from information_schema.columns"
						+ " where lower(table_name) = 'refresh_token' order by ordinal_position",
				(rs, rowNum) -> "열 " + rs.getString(1) + " " + rs.getString(2) + "(" + rs.getString(3) + ") "
						+ rs.getString(4)));
		모양.addAll(this.jdbcTemplate.query(
				"select index_name, column_name from information_schema.index_columns"
						+ " where lower(table_name) = 'refresh_token' order by index_name, ordinal_position",
				(rs, rowNum) -> "인덱스 " + rs.getString(1).replaceFirst("(_INDEX|^PRIMARY_KEY)_[0-9A-F]+$", "$1")
						+ "(" + rs.getString(2) + ")").stream().sorted().toList());
		모양.addAll(this.jdbcTemplate.query(
				"select constraint_name, constraint_type from information_schema.table_constraints"
						+ " where lower(table_name) = 'refresh_token' order by constraint_name",
				(rs, rowNum) -> "제약 " + rs.getString(1) + " " + rs.getString(2)));
		return 모양;
	}

	/** 계정당 1행이다 (sp-docs/domain-model.md §2.2). 매번 DB 에서 다시 읽는다. */
	private RefreshToken 행(Account account) {
		return this.refreshTokenRepository.findByAccountId(account.getId()).orElseThrow();
	}

	/** 거부된 재발급이 행의 값(토큰·만료·직전 토큰·회전 시각)을 바꾸지 않았는가. */
	private void 행이_그대로다(Account account, RefreshToken 전) {
		RefreshToken 후 = 행(account);
		assertThat(후.getId()).isEqualTo(전.getId());
		assertThat(후.getToken()).isEqualTo(전.getToken());
		assertThat(후.getExpiresAt()).isEqualTo(전.getExpiresAt());
		assertThat(후.getPreviousToken()).isEqualTo(전.getPreviousToken());
		assertThat(후.getRotatedAt()).isEqualTo(전.getRotatedAt());
	}

	/** 로그인하고 응답의 Refresh Token 을 돌려준다. */
	private String 로그인한다(String email) throws Exception {
		String body = this.mockMvc.perform(post("/api/v1/auth/login")
						.contentType(MediaType.APPLICATION_JSON)
						.characterEncoding(StandardCharsets.UTF_8)
						.content("{\"email\": \"" + email + "\", \"password\": \"" + RAW_PASSWORD + "\"}"))
				.andExpect(status().isOk())
				.andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
		return JsonPath.read(body, "$.data.refreshToken");
	}

	private static MockHttpServletRequestBuilder reissue(String refreshToken) {
		return post("/api/v1/auth/reissue")
				.contentType(MediaType.APPLICATION_JSON)
				.characterEncoding(StandardCharsets.UTF_8)
				.content("{\"refreshToken\": \"" + refreshToken + "\"}");
	}

	/** 인증된 계정. 프로필은 만들지 않는다 — auth 는 프로필을 소유하지 않는다. */
	private Account 계정을_만든다(String email) {
		Account account = this.accountRepository.saveAndFlush(Account.builder()
				.email(email)
				// 런타임에 인코딩한다. 해시를 테스트 파일에 적으면 커밋되는 픽스처가 된다
				// (sp-docs/requirements/member.md §10.2)
				.password(this.passwordEncoder.encode(RAW_PASSWORD))
				.build());
		account.markEmailVerified(Clock.systemDefaultZone());
		return this.accountRepository.saveAndFlush(account);
	}

}
