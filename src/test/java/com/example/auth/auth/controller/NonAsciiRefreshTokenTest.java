package com.example.auth.auth.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.example.auth.account.entity.Account;
import com.example.auth.account.entity.Role;
import com.example.auth.account.repository.AccountRepository;
import com.example.auth.account.repository.AccountTokenRepository;
import com.example.auth.auth.entity.RefreshToken;
import com.example.auth.auth.repository.RefreshTokenRepository;
import com.example.auth.global.error.GlobalExceptionHandler;
import com.example.auth.global.security.JwtTokenProvider;
import com.example.auth.support.RecordingStatementInspector;
import com.example.auth.support.TestRsaKeys;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.jayway.jsonpath.JsonPath;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.time.Clock;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultMatcher;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * sp-docs/plan/phase2-auth-member.md AU-36 의 검증표다. ASCII 밖 글자(코드 포인트가 U+0080 이상)가 든 Refresh Token 은 어느 행에도
 * 없는 값이다 — 재발급은 행을 찾지 않고 401 {@code A002}, 로그아웃은 대조하지 않고 아무것도 하지 않는 204 다
 * (sp-docs/requirements/member.md §6.0·§6.4, sp-docs/api-contract.md §2.1).
 *
 * <p><b>그 값을 실은 문장이 나가지 않는 것을 본다.</b> 두 토큰 열은 ascii 라 MySQL 은 그런 값과 그 열의 비교를 거부한다
 * (sp-docs/domain-model.md §2.2). H2 는 그 비교를 받아 판정이 없어도 응답·행·로그가 같다 — 다른 것은 문장이 나가는 것뿐이다
 * (sp-docs/plan/phase1.md 의 D-59 가 쟀다). 그래서 Hibernate 가 준비한 SQL 을 기록기({@link RecordingStatementInspector})로 본다.
 * 기록은 정적이고 이 설정을 단 컨텍스트들이 함께 쓰므로 관측할 요청 바로 앞에서 비운다. 「SQL 이 없다」 를 보는 테스트는 기록기가
 * 이 컨텍스트의 SQL 을 적는지도 함께 본다(대조).
 *
 * <p>ASCII 의 모든 글자를 붙인 값은 판정이 ASCII 의 어느 글자도 거르지 않는지 — 값의 꼴을 보는 검사가 되지 않는지 — 를 본다. 그
 * 값은 지금처럼 DB 의 비교를 받는다.
 *
 * <p>정리는 seed 가 아닌 계정과 {@code refresh_token}·{@code account_token} 의 행을 지운다. H2 는 테스트 클래스 사이에 공유되므로
 * seed 는 남긴다.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestPropertySource(properties = "spring.jpa.properties.hibernate.session_factory.statement_inspector="
		+ "com.example.auth.support.RecordingStatementInspector")
class NonAsciiRefreshTokenTest {

	private static final String RAW_PASSWORD = "Passw0rd!";

	/** V3 seed 의 계정 (sp-docs/requirements/member.md §10.1). 정리가 남긴다. */
	private static final String ADMIN_EMAIL = "admin@example.com";

	/** 이 클래스가 만드는 계정. 테스트마다 정리가 지운다. */
	private static final String EMAIL = "au36-non-ascii@example.com";

	/** ASCII 의 모든 글자 — U+0000 부터 U+007F 까지 차례로. */
	private static final String ALL_ASCII = IntStream.range(0, 0x80)
			.mapToObj(c -> String.valueOf((char) c))
			.collect(Collectors.joining());

	/** {@code refresh_token} 을 읽는 SELECT — 재발급이 행을 찾는 문장이다. */
	private static final Pattern SELECT_REFRESH_TOKEN =
			Pattern.compile("(?is)^\\s*select\\b.*\\bfrom\\s+refresh_token\\b");

	/** {@code refresh_token} 의 DELETE — 로그아웃의 대조가 그 조건이다. */
	private static final Pattern DELETE_REFRESH_TOKEN = Pattern.compile("(?is)^\\s*delete\\s+from\\s+refresh_token\\b");

	/** 어느 행에도 없는 값의 재발급이 남기는 줄 — {@code BusinessException} 처리기의 WARN 이다. */
	private static final String A002_WARN = "WARN " + GlobalExceptionHandler.class.getName() + " business exception: A002";

	@DynamicPropertySource
	static void jwtPrivateKey(DynamicPropertyRegistry registry) {
		TestRsaKeys.registerPrivateKeyLocation(registry);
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

	/** 어느 행에도 없는 ASCII 값을 발급 경로로 만든다 (sp-docs/conventions.md §9.2). 저장하지 않는다. */
	@Autowired
	private JwtTokenProvider jwtTokenProvider;

	/** 요청 본문을 앱과 같은 매퍼로 풀어 보내려는 값인지 본다(픽스처). */
	@Autowired
	private ObjectMapper objectMapper;

	/** 로그 줄의 전제를 읽는다. Hibernate 를 거치지 않아 기록기에 적히지 않는다. */
	@Autowired
	private JdbcTemplate jdbcTemplate;

	/** <b>seed 행은 남긴다.</b> {@code fk_refresh_token_account}·{@code fk_account_token_account} 가 있으므로 토큰을 먼저 지운다. */
	@AfterEach
	void 정리() {
		this.accountTokenRepository.deleteAllInBatch();
		this.refreshTokenRepository.deleteAll();
		this.refreshTokenRepository.flush();
		this.accountRepository.deleteAll(this.accountRepository.findAll().stream()
				.filter(account -> !ADMIN_EMAIL.equals(account.getEmail()))
				.toList());
	}

	/**
	 * 검증표의 첫 줄. {@code WWW-Authenticate} 가 없는 것은 재발급이 본문의 Refresh Token 을 거부한 401 이어서다
	 * (sp-docs/api-contract.md §8.5 의 「싣지 않는 401」).
	 */
	@ParameterizedTest(name = "{displayName} [{0}]")
	@EnumSource(NonAscii.class)
	@DisplayName("재발급 — 지금 Refresh Token 에서 만든 ASCII 밖 값은 401 A002 이고 WWW-Authenticate 가 없으며, 행이 그대로이고 회전하지 않았고 SQL 을 내지 않는다")
	void 재발급은_ASCII_밖_값을_DB_에_보내지_않는다(NonAscii 값) throws Exception {
		Session session = 로그인한다();
		RefreshToken 전 = 행(session.account());
		String body = 본문(값, session.refreshToken());

		RecordingStatementInspector.clear();
		this.mockMvc.perform(reissue(body))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"))
				.andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
		assertThat(RecordingStatementInspector.statements()).as("그 요청 동안 Hibernate 가 준비한 SQL").isEmpty();

		행이_그대로다(session.account(), 전);
		assertThat(행(session.account()).getRotatedAt()).as("회전하지 않았다").isNull();
		기록기가_적는다();
	}

	/** 검증표의 둘째 줄. */
	@ParameterizedTest(name = "{displayName} [{0}]")
	@EnumSource(NonAscii.class)
	@DisplayName("로그아웃 — 유효한 Access Token 과 함께 보낸 ASCII 밖 값은 204 이고, 행이 그대로이며 SQL 을 내지 않는다")
	void 로그아웃은_ASCII_밖_값을_DB_에_보내지_않는다(NonAscii 값) throws Exception {
		Session session = 로그인한다();
		RefreshToken 전 = 행(session.account());
		String body = 본문(값, session.refreshToken());

		RecordingStatementInspector.clear();
		this.mockMvc.perform(logout(session.accessToken(), body))
				.andExpect(status().isNoContent());
		assertThat(RecordingStatementInspector.statements()).as("그 요청 동안 Hibernate 가 준비한 SQL").isEmpty();

		행이_그대로다(session.account(), 전);
		기록기가_적는다();
	}

	/**
	 * 검증표의 셋째 줄 중 재발급. 붙인 글자는 JSON 의 유니코드 이스케이프로 보낸다 — C0 제어 문자와 큰따옴표·백슬래시는 JSON
	 * 문자열에 그대로 둘 수 없다.
	 */
	@Test
	@DisplayName("재발급 — 지금 Refresh Token 뒤에 ASCII 의 모든 글자(U+0000~U+007F)를 붙인 값은 401 A002 이고 행이 그대로이며, refresh_token 을 읽는 SELECT 가 나간다")
	void 재발급_ASCII_의_모든_글자를_붙인_값은_DB_의_비교를_받는다() throws Exception {
		Session session = 로그인한다();
		RefreshToken 전 = 행(session.account());
		String body = 본문(session.refreshToken() + 이스케이프(ALL_ASCII), session.refreshToken() + ALL_ASCII);

		RecordingStatementInspector.clear();
		this.mockMvc.perform(reissue(body))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"));
		assertThat(RecordingStatementInspector.statements()).as("평소의 문장 — refresh_token 을 읽는 SELECT")
				.anyMatch(sql -> SELECT_REFRESH_TOKEN.matcher(sql).find());

		행이_그대로다(session.account(), 전);
	}

	/** 검증표의 셋째 줄 중 로그아웃. 값은 위와 같다. */
	@Test
	@DisplayName("로그아웃 — 지금 Refresh Token 뒤에 ASCII 의 모든 글자(U+0000~U+007F)를 붙인 값은 204 이고 행이 그대로이며, refresh_token 의 DELETE 가 나간다")
	void 로그아웃_ASCII_의_모든_글자를_붙인_값은_DB_의_비교를_받는다() throws Exception {
		Session session = 로그인한다();
		RefreshToken 전 = 행(session.account());
		String body = 본문(session.refreshToken() + 이스케이프(ALL_ASCII), session.refreshToken() + ALL_ASCII);

		RecordingStatementInspector.clear();
		this.mockMvc.perform(logout(session.accessToken(), body))
				.andExpect(status().isNoContent());
		assertThat(RecordingStatementInspector.statements()).as("평소의 문장 — refresh_token 의 DELETE")
				.anyMatch(sql -> DELETE_REFRESH_TOKEN.matcher(sql).find());

		행이_그대로다(session.account(), 전);
	}

	/**
	 * 검증표의 넷째 줄 — 순서를 본다. U+3000 은 빈 값의 판정({@code StringUtils.hasText})이 공백으로 보는 ASCII 밖 글자다. 그
	 * 판정이 이 판정보다 앞이라 {@code A001} 이다.
	 */
	@Test
	@DisplayName("재발급 — 공백 글자 하나만인 값(U+3000)은 401 A001 이고 SQL 을 내지 않는다")
	void 재발급_공백_글자_하나만인_값은_A001() throws Exception {
		String body = 본문("\u3000", "\u3000");

		RecordingStatementInspector.clear();
		this.mockMvc.perform(reissue(body))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A001"));
		assertThat(RecordingStatementInspector.statements()).as("그 요청 동안 Hibernate 가 준비한 SQL").isEmpty();

		기록기가_적는다();
	}

	/**
	 * 검증표의 다섯째 줄. 첫 두 줄의 요청이 앱({@code com.example.auth})과 Hibernate({@code org.hibernate})의 로거에 남긴 INFO 이상의
	 * 줄을, 어느 행에도 없는 ASCII 값을 보낸 같은 요청의 줄과 견준다 — 재발급은 {@code A002} 의 WARN 하나, 로그아웃은 없다. ERROR 가
	 * 없다. INFO 이상을 보는 것은 운영 프로파일이 INFO 미만만 버려서다 (sp-docs/conventions.md §8.2).
	 */
	@ParameterizedTest(name = "{displayName} [{0}]")
	@EnumSource(NonAscii.class)
	@DisplayName("ASCII 밖 값의 재발급·로그아웃이 남긴 INFO 이상의 줄은 어느 행에도 없는 ASCII 값의 같은 요청과 같다 — 재발급은 A002 WARN 하나, 로그아웃은 없다")
	void 로그는_어느_행에도_없는_ASCII_값과_같다(NonAscii 값) throws Exception {
		Session session = 로그인한다();
		String 모르는_값 = this.jwtTokenProvider.issue(session.account().getId(), Role.USER).refreshToken();
		assertThat(this.jdbcTemplate.queryForObject(
				"select count(*) from refresh_token where token = ? or previous_token = ?", Integer.class, 모르는_값, 모르는_값))
				.as("전제 — 어느 행의 token·previous_token 과도 다른 ASCII 값이다")
				.isZero();
		String 모르는_본문 = 본문(모르는_값, 모르는_값);
		String body = 본문(값, session.refreshToken());

		List<String> 모르는_값의_재발급 = 줄(reissue(모르는_본문),
				status().isUnauthorized(), jsonPath("$.error.code").value("A002"));
		List<String> 모르는_값의_로그아웃 = 줄(logout(session.accessToken(), 모르는_본문), status().isNoContent());
		assertThat(모르는_값의_재발급).as("대조 — 어느 행에도 없는 ASCII 값의 재발급").containsExactly(A002_WARN);
		assertThat(모르는_값의_로그아웃).as("대조 — 어느 행에도 없는 ASCII 값의 로그아웃").isEmpty();

		assertThat(줄(reissue(body))).as("재발급").isEqualTo(모르는_값의_재발급);
		assertThat(줄(logout(session.accessToken(), body))).as("로그아웃").isEqualTo(모르는_값의_로그아웃);
	}

	/**
	 * 검증표의 첫 두 줄의 값 — 지금 Refresh Token 에서 만든다. 붙이는 글자는 경계(U+0080)와 UTF-8 의 2·3·4바이트 글자이고, 3바이트
	 * 글자는 JSON 의 유니코드 이스케이프로도 보낸다. 붙인 값은 그 글자를 지우거나 다른 글자로 바꾼 뒤 찾는 구현을 잡는다 — 지운 값은
	 * 지금 세션에 닿는다. 첫 글자를 전각으로 바꾼 값은 판정 앞에서 호환 정규화(예: NFKC·NFKD)하는 구현과 첫 글자를 건너뛰는 구현을
	 * 잡는다 — 호환 정규화하면 지금 Refresh Token 이 되고, ASCII 밖 글자가 맨 앞이다.
	 */
	enum NonAscii {

		/** U+0080 을 붙인다 — ASCII 밖의 첫 코드 포인트(경계). */
		U0080 {
			@Override
			String presented(String token) {
				return token + "\u0080";
			}
		},

		/** é(U+00E9)를 붙인다 — UTF-8 의 2바이트. */
		E_ACUTE {
			@Override
			String presented(String token) {
				return token + "\u00e9";
			}
		},

		/** 한(U+D55C)을 붙인다 — UTF-8 의 3바이트. */
		HAN {
			@Override
			String presented(String token) {
				return token + "\ud55c";
			}
		},

		/** U+1F600 을 붙인다 — UTF-8 의 4바이트, 보조 평면. 자바 문자열에서는 서로게이트 둘이다. */
		U1F600 {
			@Override
			String presented(String token) {
				return token + Character.toString(0x1F600);
			}
		},

		/** 한(U+D55C)을 JSON 의 유니코드 이스케이프로 붙인다 — 요청의 바이트는 ASCII 이고, 풀린 문자열에서는 ASCII 밖이다. */
		HAN_ESCAPED {
			@Override
			String presented(String token) {
				return HAN.presented(token);
			}

			@Override
			String json(String token) {
				return token + 이스케이프("\ud55c");
			}

			@Override
			void 전제(String token, String body) {
				assertThat(StandardCharsets.US_ASCII.newEncoder().canEncode(body)).as("픽스처 — 요청의 바이트는 ASCII 다").isTrue();
			}
		},

		/** 첫 글자를 그 전각 글자로 바꾼다 — ASCII 의 U+0021~U+007E 에 대응하는 U+FF01~U+FF5E 다. */
		FULLWIDTH_FIRST {
			@Override
			String presented(String token) {
				return (char) (token.charAt(0) + 0xFEE0) + token.substring(1);
			}

			@Override
			void 전제(String token, String body) {
				for (Normalizer.Form form : List.of(Normalizer.Form.NFKC, Normalizer.Form.NFKD)) {
					assertThat(Normalizer.normalize(presented(token), form))
							.as("픽스처 — %s 가 지금 Refresh Token 으로 되돌린다", form)
							.isEqualTo(token);
				}
			}
		};

		/** 서버가 본문을 풀어 얻는 문자열. */
		abstract String presented(String token);

		/** 본문의 JSON 문자열에 적는 글자들. 이스케이프하지 않는 값은 {@link #presented} 와 같다. */
		String json(String token) {
			return presented(token);
		}

		/** 그 값이 잡으려는 구현에 닿는 꼴인가(픽스처). */
		void 전제(String token, String body) {
		}

	}

	/** 그 값을 담은 요청 본문. 값마다 잡으려는 구현에 닿는 꼴인지도 본다(픽스처). */
	private String 본문(NonAscii 값, String token) throws Exception {
		String body = 본문(값.json(token), 값.presented(token));
		값.전제(token, body);
		return body;
	}

	/** {@code json} 을 {@code refreshToken} 의 JSON 문자열로 적은 본문. 앱과 같은 매퍼로 풀면 {@code presented} 인지 본다(픽스처). */
	private String 본문(String json, String presented) throws Exception {
		String body = "{\"refreshToken\": \"" + json + "\"}";
		assertThat(this.objectMapper.readTree(body).get("refreshToken").asText())
				.as("픽스처 — 본문을 풀면 보내려는 값이다")
				.isEqualTo(presented);
		return body;
	}

	/** 글자(UTF-16 코드 단위)마다 JSON 의 유니코드 이스케이프 — 백슬래시, u, 16진 네 자리 — 로 적는다. */
	private static String 이스케이프(String text) {
		return text.chars().mapToObj(c -> String.format("\\u%04x", c)).collect(Collectors.joining());
	}

	/**
	 * 요청 하나를 보내고 그동안 앱과 Hibernate 의 로거에 남은 INFO 이상의 줄을 「수준 로거 메시지」 로 준다. 두 로거에 붙인
	 * {@link ListAppender} 가 그 아래 로거의 줄을 받는다.
	 */
	private List<String> 줄(MockHttpServletRequestBuilder request, ResultMatcher... expectations) throws Exception {
		ListAppender<ILoggingEvent> appender = new ListAppender<>();
		appender.start();
		List<Logger> loggers = Stream.of("com.example.auth", "org.hibernate")
				.map(name -> (Logger) LoggerFactory.getLogger(name))
				.toList();
		loggers.forEach(logger -> logger.addAppender(appender));
		try {
			this.mockMvc.perform(request).andExpectAll(expectations);
		} finally {
			loggers.forEach(logger -> logger.detachAppender(appender));
			appender.stop();
		}
		return appender.list.stream()
				.filter(event -> event.getLevel().isGreaterOrEqual(Level.INFO))
				.map(event -> event.getLevel() + " " + event.getLoggerName() + " " + event.getFormattedMessage())
				.toList();
	}

	/**
	 * 대조 — 기록기가 이 컨텍스트에서 Hibernate 가 준비한 SQL 을 적는다. 적지 않으면 「SQL 이 없다」 는 단언은 아무것도 보지 않는다.
	 * {@code refresh_token} 을 읽어 그 SELECT 가 적혔는지 본다.
	 */
	private void 기록기가_적는다() {
		RecordingStatementInspector.clear();
		this.refreshTokenRepository.findByAccountId(0L);
		assertThat(RecordingStatementInspector.statements())
				.as("대조 — 기록기가 이 컨텍스트의 SQL 을 적는다")
				.anyMatch(sql -> SELECT_REFRESH_TOKEN.matcher(sql).find());
	}

	/** 계정당 1행이다 (sp-docs/domain-model.md §2.2). 매번 DB 에서 다시 읽는다. */
	private RefreshToken 행(Account account) {
		return this.refreshTokenRepository.findByAccountId(account.getId()).orElseThrow();
	}

	/** 요청이 행을 지우지 않았고 그 값(토큰·만료·직전 토큰·회전 시각)을 바꾸지 않았는가. */
	private void 행이_그대로다(Account account, RefreshToken 전) {
		RefreshToken 후 = this.refreshTokenRepository.findByAccountId(account.getId()).orElse(null);
		assertThat(후).as("행이 남았다").isNotNull();
		assertThat(후.getId()).isEqualTo(전.getId());
		assertThat(후.getToken()).isEqualTo(전.getToken());
		assertThat(후.getExpiresAt()).isEqualTo(전.getExpiresAt());
		assertThat(후.getPreviousToken()).isEqualTo(전.getPreviousToken());
		assertThat(후.getRotatedAt()).isEqualTo(전.getRotatedAt());
	}

	/** 로그인한 세션 — 그 계정과 응답의 두 토큰. */
	private record Session(Account account, String accessToken, String refreshToken) { }

	/** 인증된 계정을 만들고 로그인한다. 프로필은 만들지 않는다 — auth 는 프로필을 소유하지 않는다. */
	private Session 로그인한다() throws Exception {
		Account account = this.accountRepository.saveAndFlush(Account.builder()
				.email(EMAIL)
				// 런타임에 인코딩한다. 해시를 테스트 파일에 적으면 커밋되는 픽스처가 된다 (sp-docs/requirements/member.md §10.2)
				.password(this.passwordEncoder.encode(RAW_PASSWORD))
				.build());
		account.markEmailVerified(Clock.systemDefaultZone());
		this.accountRepository.saveAndFlush(account);

		String body = this.mockMvc.perform(post("/api/v1/auth/login")
						.contentType(MediaType.APPLICATION_JSON)
						.characterEncoding(StandardCharsets.UTF_8)
						.content("{\"email\": \"" + EMAIL + "\", \"password\": \"" + RAW_PASSWORD + "\"}"))
				.andExpect(status().isOk())
				.andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
		return new Session(account, JsonPath.read(body, "$.data.accessToken"), JsonPath.read(body, "$.data.refreshToken"));
	}

	private static MockHttpServletRequestBuilder reissue(String body) {
		return post("/api/v1/auth/reissue")
				.contentType(MediaType.APPLICATION_JSON)
				.characterEncoding(StandardCharsets.UTF_8)
				.content(body);
	}

	/** 로그아웃은 인증이 필요하고 본문으로 Refresh Token 을 받는다 (sp-docs/api-contract.md §2.1). */
	private static MockHttpServletRequestBuilder logout(String accessToken, String body) {
		return post("/api/v1/auth/logout")
				.header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
				.contentType(MediaType.APPLICATION_JSON)
				.characterEncoding(StandardCharsets.UTF_8)
				.content(body);
	}

}
