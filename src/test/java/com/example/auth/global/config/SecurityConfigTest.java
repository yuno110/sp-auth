package com.example.auth.global.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.auth.account.entity.Account;
import com.example.auth.account.entity.Role;
import com.example.auth.account.repository.AccountRepository;
import com.example.auth.account.support.AccountReader;
import com.example.auth.auth.entity.LoginAttempt;
import com.example.auth.auth.entity.RefreshToken;
import com.example.auth.auth.repository.RefreshTokenRepository;
import com.example.auth.global.error.BusinessException;
import com.example.auth.global.error.TokenAuthenticationException;
import com.example.auth.global.security.JwtTokenProvider;
import com.example.auth.global.security.SecurityErrorResponder;
import com.example.auth.support.TestRsaKeys;
import com.example.auth.support.TestTokens;
import com.example.securityprobe.CurrentAccountProbeController;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * sp-docs/plan/phase1.md §4 AU-04 의 "검증" 표 중 인가 쪽을 테스트로 옮긴 것이다. 이메일 인증·
 * 비밀번호 재설정·계정 목록의 경로, 무인증 경로에 실린 거부되는 토큰, CORS 의 노출 헤더는
 * sp-docs/plan/phase2-auth-member.md 의 AU-13 이, CORS 처리가 거부한 요청의 응답은 같은 계획의
 * AU-33 이, 401 의 {@code WWW-Authenticate} 는 같은 계획의 AU-34 가, Refresh Token 을 {@code Authorization: Bearer}
 * 에 실은 요청의 응답은 같은 계획의 AU-35 가, {@code iss} 가 계약값이 아닌 토큰의 응답은 같은 계획의 AU-37 이 더했다.
 *
 * <p>업무 경로의 정본은 sp-docs/api-contract.md §2, 인프라 경로는 sp-docs/security.md §5.1.1 이다.
 *
 * <p>무인증 경로의 기대값을 "200"이 아니라 <b>"401 이 아님"</b>으로 둔다 — 이 테스트가 보는 것은
 * 인가 규칙이 그 경로를 여는지다. 인가를 지난 뒤의 상태는 핸들러가 정하고, 이 테스트가 보는 것이
 * 아니다.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityConfigTest {

	/** application-test.yml 이 주는 테스트 전용 오리진. */
	private static final String ALLOWED_ORIGIN = "http://localhost:3000";

	/**
	 * sp-docs/api-contract.md §8.5 의 「{@code WWW-Authenticate}」 표 — {@code A001} 의 챌린지. 리터럴로 둔다 —
	 * {@code ErrorCode} 에서 읽으면 그 표가 틀려도 녹색이다.
	 */
	private static final String A001_챌린지 = "Bearer realm=\"sp\"";

	/** 같은 표 — {@code A002}·{@code A003} 의 챌린지. */
	private static final String INVALID_TOKEN_챌린지 = "Bearer realm=\"sp\", error=\"invalid_token\"";

	/** 재발급 본문의 만료가 심는 계정. 그 테스트가 끝나면 {@link #만료된_세션을_지운다} 가 지운다. */
	private static final String 만료된_세션의_이메일 = "au35-expired-session@example.com";

	@DynamicPropertySource
	static void jwtPrivateKey(DynamicPropertyRegistry registry) {
		TestRsaKeys.registerPrivateKeyLocation(registry);
	}

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private JwtTokenProvider jwtTokenProvider;

	/** 만료된 토큰 픽스처를 애플리케이션의 서명 키로 만든다 ({@link TestTokens}). */
	@Autowired
	private JwtEncoder jwtEncoder;

	@Autowired
	private CorsConfigurationSource corsConfigurationSource;

	@Autowired
	private SecurityErrorResponder securityErrorResponder;

	@Autowired
	private ApplicationContext applicationContext;

	/** 재발급 본문의 만료가 세션을 심고 지운다. */
	@Autowired
	private RefreshTokenRepository refreshTokenRepository;

	/** 재발급 본문의 만료가 계정을 심고 지운다. */
	@Autowired
	private AccountRepository accountRepository;

	/** 로그인 실패가 커밋한 {@code login_attempt} 행을 지우고, 재발급 본문이 어느 행에도 없는 값인지 본다. */
	@Autowired
	private JdbcTemplate jdbcTemplate;

	/**
	 * 재발급 본문의 만료가 심은 세션과 계정을 지운다 — 테스트 클래스들이 H2 하나를 나눠 쓴다 (sp-docs/tech-stack.md §5.3).
	 * 다른 테스트에서는 지울 것이 없다.
	 */
	@AfterEach
	void 만료된_세션을_지운다() {
		this.accountRepository.findByEmail(만료된_세션의_이메일).ifPresent(account -> {
			this.refreshTokenRepository.findByAccountId(account.getId()).ifPresent(this.refreshTokenRepository::delete);
			this.accountRepository.delete(account);
		});
	}

	// --- 업무 경로 (sp-docs/api-contract.md §2) ---

	@ParameterizedTest(name = "{0} {1}")
	@CsvSource({
			"GET,/api/v1/accounts/me",
			"PATCH,/api/v1/accounts/me/password",
			"DELETE,/api/v1/accounts/me",
			"POST,/api/v1/auth/logout",
			// 계정 목록 (sp-docs/api-contract.md §2.5). POST /accounts 의 permitAll 이 메서드를 붙인
			// 그대로여야 이 경로가 열리지 않는다 (§2.4 의 SecurityConfig 문단)
			"GET,/api/v1/accounts"
	})
	@DisplayName("인증이 필요한 경로는 토큰 없이 401 A001 이다")
	void 인증이_필요한_경로(String method, String path) throws Exception {
		this.mockMvc.perform(request(HttpMethod.valueOf(method), path))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.error.code").value("A001"))
				.andExpect(jsonPath("$.error.message").value("인증이 필요합니다."));
	}

	@ParameterizedTest(name = "{0} {1}")
	@CsvSource({
			"POST,/api/v1/accounts",
			"GET,/api/v1/accounts/check-email",
			"POST,/api/v1/auth/login",
			"POST,/api/v1/auth/reissue",
			// 이메일 인증과 비밀번호 재설정 (sp-docs/api-contract.md §2.4)
			"POST,/api/v1/accounts/email-verification",
			"POST,/api/v1/accounts/email-verification/confirm",
			"POST,/api/v1/accounts/password-reset",
			"POST,/api/v1/accounts/password-reset/confirm"
	})
	@DisplayName("무인증 경로는 토큰 없이도 401 이 아니다")
	void 무인증_경로(String method, String path) throws Exception {
		this.mockMvc.perform(request(HttpMethod.valueOf(method), path))
				.andExpect(notUnauthorized());
	}

	/**
	 * sp-docs/api-contract.md §2.4 의 경로는 메서드를 붙여 하나씩 열었다. 같은 경로를 다른 메서드로
	 * 부르면 무인증으로 열리지 않는다 — 메서드 없이 경로만 열면 이 요청들이 인가를 지나 401 이
	 * 아니게 된다.
	 */
	@ParameterizedTest(name = "{0} {1}")
	@CsvSource({
			"GET,/api/v1/accounts/email-verification",
			"GET,/api/v1/accounts/email-verification/confirm",
			"GET,/api/v1/accounts/password-reset",
			"GET,/api/v1/accounts/password-reset/confirm"
	})
	@DisplayName("무인증 경로를 다른 메서드로 부르면 토큰 없이 401 A001 이다")
	void 무인증_경로의_다른_메서드는_열리지_않는다(String method, String path) throws Exception {
		this.mockMvc.perform(request(HttpMethod.valueOf(method), path))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.error.code").value("A001"))
				.andExpect(jsonPath("$.error.message").value("인증이 필요합니다."));
	}

	/**
	 * 무인증 경로에 거부되는 토큰을 실어도 인증 경로와 같은 401 코드다.
	 *
	 * <p>sp-docs/plan/phase2-auth-member.md 의 AU-13 이 정한 테스트다. 화면이 무인증 요청에 저장된
	 * 토큰을 실을 때의 응답을 고정한다(같은 계획 §5.2). 코드의 경계는 sp-docs/api-contract.md §8.5
	 * 의 표다.
	 *
	 * <p>Bearer 토큰 필터는 인가 규칙과 무관하게 실린 토큰을 검증하고, 실패하면 인가에 닿기 전에
	 * 끊는다. 그래서 같은 {@code Authorization} 을 인증 경로({@code GET /api/v1/accounts/me})에 실은
	 * 응답을 함께 보고, 둘이 같은 코드인지 단언한다.
	 *
	 * <p><b>케이스는 필터가 끊는 토큰으로 한다</b> — AU-13 의 완료 기준이다. claim 계약 위반(예:
	 * 열거 밖 {@code role})은 여기서 단언하지 않는다 — AU-13 이 그 결과는 단언하지 말고 관측해
	 * 보고하라고 정했고, 정본은 무인증 경로의 그 응답을 약속하지 않는다(sp-docs/api-contract.md §8.5 의
	 * 「무인증 경로에 실린 토큰」). auth 는 그 계약을 {@code @CurrentAccount} 의 인자 해석에서
	 * 집행한다(§8.5 의 블록인용).
	 */
	@ParameterizedTest(name = "{0} {1} + {2}")
	@MethodSource("무인증_경로와_거부되는_토큰")
	@DisplayName("무인증 경로에 거부되는 토큰을 실으면 인증 경로와 같은 401 코드다")
	void 무인증_경로의_거부되는_토큰(HttpMethod method, String path, 거부되는_토큰 token) throws Exception {
		String authorization = authorizationOf(token);

		this.mockMvc.perform(get("/api/v1/accounts/me").header(HttpHeaders.AUTHORIZATION, authorization))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value(token.code));

		this.mockMvc.perform(request(method, path).header(HttpHeaders.AUTHORIZATION, authorization))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.error.code").value(token.code))
				.andExpect(jsonPath("$.error.message").value(token.message));
	}

	static Stream<Arguments> 무인증_경로와_거부되는_토큰() {
		List<Arguments> paths = List.of(
				Arguments.of(HttpMethod.GET, "/api/v1/accounts/check-email"),
				Arguments.of(HttpMethod.POST, "/api/v1/auth/login"),
				Arguments.of(HttpMethod.POST, "/api/v1/accounts/email-verification/confirm"));
		return paths.stream().flatMap(path -> Stream.of(거부되는_토큰.values())
				.map(token -> Arguments.of(path.get()[0], path.get()[1], token)));
	}

	/**
	 * 선언 순서 결함은 두 경로를 <b>함께</b> 봐야 드러난다. {@code /accounts}(무인증)를 먼저
	 * 선언하면 {@code /accounts/me} 가 그 규칙에 먹혀 <b>내 계정이 무인증으로 열린다.</b>
	 */
	@Test
	@DisplayName("/accounts/me 가 /accounts 보다 먼저 선언되어 있다")
	void 경로_선언_순서() throws Exception {
		this.mockMvc.perform(get("/api/v1/accounts/me"))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A001"));

		this.mockMvc.perform(post("/api/v1/accounts"))
				.andExpect(notUnauthorized());
	}

	@Test
	@DisplayName("선언되지 않은 경로는 인증을 요구한다")
	void 선언되지_않은_경로는_막힌다() throws Exception {
		this.mockMvc.perform(get("/api/v1/somewhere-new"))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A001"));
	}

	// --- 인프라 경로 (sp-docs/security.md §5.1.1) ---

	@Test
	@DisplayName("토큰 없이 /swagger-ui.html 은 302 로 /swagger-ui/index.html 로 간다")
	void swagger_진입점은_인증_없이_열린다() throws Exception {
		this.mockMvc.perform(get("/swagger-ui.html"))
				.andExpect(status().is3xxRedirection())
				// /login 으로 가면 폼 로그인이 살아 있거나 permitAll 이 빠진 것이다
				.andExpect(redirectedUrl("/swagger-ui/index.html"));
	}

	@Test
	@DisplayName("토큰 없이 /swagger-ui/index.html 이 200 이다")
	void swagger_ui_는_인증_없이_열린다() throws Exception {
		this.mockMvc.perform(get("/swagger-ui/index.html"))
				.andExpect(status().isOk());
	}

	@Test
	@DisplayName("토큰 없이 /v3/api-docs 가 200 과 OpenAPI 문서를 돌려준다")
	void api_docs_는_인증_없이_열린다() throws Exception {
		this.mockMvc.perform(get("/v3/api-docs"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.openapi").exists())
				.andExpect(jsonPath("$.info.title").value("auth-service API"));
	}

	/**
	 * health 는 인증 없이 열리고 200 {@code UP} 이다. <b>sp-docs/tech-stack.md §4.7 의 「{@code /actuator/health} 는
	 * SMTP 를 따르지 않는다」 를 이 테스트가 묶는다</b> — 메일 헬스 지표를 켜면 SMTP 에 닿지 않는 이 컨텍스트에서
	 * health 가 503 {@code DOWN} 이 되어 여기서 빨개진다(sp-docs/plan/phase1.md 의 D-46 이 쟀다). 그래서 기대값을
	 * 위 클래스 javadoc 의 「401 이 아님」 꼴로 바꾸지 않는다 — 바꾸면 이 테스트의 그 묶음이 조용히 사라진다.
	 *
	 * <p>묶는 것은 test 프로파일의 컨텍스트다 — 다른 프로파일의 설정 파일이 그 지표를 켜는 것은 이 테스트가 보지
	 * 않는다.
	 */
	@Test
	@DisplayName("/actuator/health 는 인증 없이 열린다")
	void actuator_health_는_열린다() throws Exception {
		this.mockMvc.perform(get("/actuator/health"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("UP"));
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {"/actuator", "/actuator/beans", "/actuator/env", "/actuator/metrics",
			"/actuator/configprops", "/actuator/mappings"})
	@DisplayName("health 외의 actuator 경로는 노출되지 않는다")
	void actuator_는_health_만_노출한다(String path) throws Exception {
		MvcResult result = this.mockMvc.perform(get(path)).andReturn();

		assertThat(result.getResponse().getStatus())
				.as("%s 가 열려 있으면 빈 목록·환경변수·매핑이 그대로 새어 나간다", path)
				.isIn(HttpStatus.UNAUTHORIZED.value(), HttpStatus.FORBIDDEN.value(),
						HttpStatus.NOT_FOUND.value());
	}

	/**
	 * 진입점의 인가 실패다. 그 403 은 {@code WWW-Authenticate} 를 싣지 않는다 — 토큰을 거부한 것이 아니다
	 * (sp-docs/api-contract.md §8.5 의 「{@code WWW-Authenticate}」). 그 단언은 sp-docs/plan/phase2-auth-member.md
	 * 의 AU-34 가 더했다.
	 */
	@Test
	@DisplayName("유효한 토큰으로도 health 외의 actuator 경로는 403 A004 이고 WWW-Authenticate 를 싣지 않는다")
	void actuator_는_인증해도_막힌다() throws Exception {
		this.mockMvc.perform(get("/actuator/beans").header(HttpHeaders.AUTHORIZATION, bearerToken()))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.error.code").value("A004"))
				.andExpect(jsonPath("$.error.message").value("권한이 없습니다."))
				.andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
	}

	// --- STATELESS (sp-docs/security.md §1) ---

	@Test
	@DisplayName("세션이 생성되지 않고 세션 쿠키도 내려가지 않는다")
	void 세션이_생성되지_않는다() throws Exception {
		assertNoSession(this.mockMvc.perform(get("/api/v1/accounts/me")).andReturn());
		assertNoSession(this.mockMvc.perform(get("/test/current-account")
				.header(HttpHeaders.AUTHORIZATION, bearerToken())).andReturn());
	}

	// --- @CurrentAccount (sp-docs/security.md §4) ---

	@Test
	@DisplayName("@CurrentAccount 가 검증된 토큰의 sub·role 로 채워진다")
	void current_account_가_토큰에서_채워진다() throws Exception {
		this.mockMvc.perform(get("/test/current-account")
						.header(HttpHeaders.AUTHORIZATION, bearerToken()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.accountId").value(7))
				.andExpect(jsonPath("$.role").value("ADMIN"))
				.andExpect(jsonPath("$.nickname").doesNotExist());
	}

	// --- WWW-Authenticate (sp-docs/api-contract.md §8.5 의 「WWW-Authenticate」) ---

	/**
	 * 토큰 인증이 거부한 401 은 그 코드의 챌린지 하나를 싣는다 — sp-docs/plan/phase2-auth-member.md 의 AU-34 다.
	 *
	 * <p>헤더의 값 목록이 그 하나와 같은지 본다 — 헤더가 둘이 되거나 다른 속성(예: {@code error_description})이
	 * 붙으면 빨개진다. {@code MockMvc} 는 본문을 쓴 뒤에 단 헤더도 받으므로, 진입점이 본문보다 먼저 싣는지는
	 * {@code SecurityErrorResponderTest} 가 내장 서버로 본다.
	 */
	@Test
	@DisplayName("토큰 없이 인증 경로는 401 A001 이고 WWW-Authenticate 가 Bearer realm=\"sp\" 하나다")
	void 토큰_없는_401_은_A001_의_챌린지_하나를_싣는다() throws Exception {
		this.mockMvc.perform(get("/api/v1/accounts/me"))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A001"))
				.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE, A001_챌린지));
	}

	/**
	 * 필터가 거부한 토큰도 그 코드의 챌린지 하나다. 값은 예외의 종류가 아니라 코드를 따른다 — {@code b64token}
	 * 문법 위반은 {@code A001} 이라 {@code error} 가 없다(프레임워크의 Bearer 진입점은 그 요청에
	 * {@code error="invalid_token"} 을 낸다 — sp-docs/plan/phase1.md 의 D-55 가 쟀다).
	 */
	@ParameterizedTest(name = "{0}")
	@EnumSource(거부되는_토큰.class)
	@DisplayName("거부되는 토큰을 실은 인증 경로의 401 은 그 코드의 WWW-Authenticate 하나를 싣는다")
	void 거부되는_토큰의_401_은_그_코드의_챌린지_하나를_싣는다(거부되는_토큰 token) throws Exception {
		this.mockMvc.perform(get("/api/v1/accounts/me").header(HttpHeaders.AUTHORIZATION, authorizationOf(token)))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value(token.code))
				.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE, token.challenge));
	}

	/**
	 * 로그인·재발급에 실린 Access Token 을 필터가 거부한 401 도 싣는다 — 요청의 경로로 가르지 않는다
	 * (sp-docs/api-contract.md §2.1). 본문은 {@code {}} 다 — 필터를 지났다면 로그인은 {@code AU003}, 재발급은
	 * {@code A001} 이므로 {@code A002} 는 필터가 거부했다는 것이다.
	 */
	@ParameterizedTest(name = "POST {0}")
	@ValueSource(strings = {"/api/v1/auth/login", "/api/v1/auth/reissue"})
	@DisplayName("디코더가 거부하는 토큰을 실은 로그인·재발급은 401 A002 이고 WWW-Authenticate 하나를 싣는다")
	void 로그인_재발급에_실린_토큰을_필터가_거부한_401_도_챌린지를_싣는다(String path) throws Exception {
		this.mockMvc.perform(post(path)
						.header(HttpHeaders.AUTHORIZATION, authorizationOf(거부되는_토큰.JWT_아님))
						.contentType(MediaType.APPLICATION_JSON)
						.content("{}"))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"))
				.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE, INVALID_TOKEN_챌린지));
	}

	/**
	 * 서명은 맞고 {@code role} 이 열거 밖인 토큰은 필터를 지나 {@code @CurrentAccount} 의 인자 해석이 거부한다
	 * (sp-docs/api-contract.md §8.5 의 블록인용) — 그 401 도 챌린지를 싣는다. 거부한 자리를 해석된 예외로 함께
	 * 본다 — 필터가 거부했다면 디스패치가 없어 비어 있다.
	 */
	@Test
	@DisplayName("role 이 열거 밖인 토큰을 인자 해석이 거부한 401 A002 도 WWW-Authenticate 하나를 싣는다")
	void 인자_해석이_거부한_401_도_챌린지를_싣는다() throws Exception {
		MvcResult result = this.mockMvc.perform(get("/api/v1/accounts/me")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + 서명한_토큰("7", "BOGUS")))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"))
				.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE, INVALID_TOKEN_챌린지))
				.andReturn();

		assertThat(result.getResolvedException())
				.as("인자 해석이 거부해야 한다 — 필터가 거부했다면 디스패치가 없어 비어 있다")
				.isInstanceOf(BusinessException.class);
	}

	// --- iss 가 계약값이 아닌 토큰 (sp-docs/api-contract.md §6 의 iss 줄, AU-37) ---

	/**
	 * 서명·만료·{@code sub}·{@code role} 은 맞고 {@code iss} 가 계약값이 아니거나 없는 토큰이다 — sp-docs/plan/phase2-auth-member.md
	 * 의 AU-37 검증표다. 디코더는 {@code iss} 를 보지 않아({@code JwtConfigTest}) 그 토큰이 필터를 지나고, {@code @CurrentAccount}
	 * 의 인자 해석이 401 {@code A002} 로 거부한다 (sp-docs/tech-stack.md §2.1 의 집행 지점 표). 그 401 은 챌린지 하나를 싣는다
	 * (sp-docs/api-contract.md §8.5 의 「{@code WWW-Authenticate}」).
	 *
	 * <p>거부한 자리를 해석된 예외로 함께 본다 — 디코더가 거부했다면 디스패치가 없어 비어 있다. 처리기는
	 * {@link TokenAuthenticationException} 일 때만 헤더를 실으므로 그 하위형까지 본다. 경우마다 잡는 구현은 {@link 계약_밖의_iss}
	 * 가 적는다.
	 */
	@ParameterizedTest(name = "iss 가 {0}")
	@EnumSource(계약_밖의_iss.class)
	@DisplayName("iss 가 계약값이 아니거나 없는 토큰은 인자 해석이 401 A002 로 거부하고 WWW-Authenticate 하나를 싣는다")
	void iss_가_계약값이_아닌_토큰은_인자_해석이_거부한다(계약_밖의_iss 경우) throws Exception {
		MvcResult result = this.mockMvc.perform(get(경우.path)
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + 서명한_토큰("7", Role.USER.name(), 경우.issuer)))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"))
				.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE, INVALID_TOKEN_챌린지))
				.andReturn();

		assertThat(result.getResolvedException())
				.as("인자 해석이 토큰 인증의 거부로 던져야 한다 — 필터가 거부했다면 디스패치가 없어 비어 있다")
				.isInstanceOf(TokenAuthenticationException.class);
	}

	// --- Refresh Token 을 Authorization: Bearer 에 (sp-docs/api-contract.md §2.1·§8.5, AU-35) ---

	/**
	 * Refresh Token 은 JWT 가 아니다 — Bearer 에 실으면 §8.5 표의 「JWT 가 아님」 행으로 401 {@code A002} 이고, 그 챌린지 하나를
	 * 싣는다. 값은 발급 경로가 만든 Refresh Token 이다 (sp-docs/conventions.md §9.2). 앞에서는 그 토큰이 Access Token 으로
	 * 통했다 (sp-docs/security.md §5.3 의 블록인용).
	 */
	@Test
	@DisplayName("Refresh Token 을 Bearer 에 실은 인증 경로는 401 A002 이고 WWW-Authenticate 가 Bearer realm=\"sp\", error=\"invalid_token\" 하나다")
	void Refresh_Token_을_Bearer_에_실은_인증_경로() throws Exception {
		String refreshToken = this.jwtTokenProvider.issue(7L, Role.USER).refreshToken();

		this.mockMvc.perform(get("/api/v1/accounts/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + refreshToken))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"))
				.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE, INVALID_TOKEN_챌린지));
	}

	/**
	 * 무인증 경로에서도 같다 — 실린 토큰은 무인증 경로에서도 검증되고, 거부되면 핸들러에 닿기 전에 401 이다
	 * (sp-docs/api-contract.md §8.5 의 「무인증 경로에 실린 토큰」). 요청은 토큰 말고는 그대로 통하는 꼴로 보낸다. 핸들러를
	 * 고르지 않았다는 것을 함께 본다 — 디스패치가 없었다.
	 */
	@Test
	@DisplayName("Refresh Token 을 Bearer 에 실은 무인증 경로도 401 A002 이고 같은 헤더 하나이며 핸들러를 고르지 않는다")
	void Refresh_Token_을_Bearer_에_실은_무인증_경로() throws Exception {
		String refreshToken = this.jwtTokenProvider.issue(7L, Role.USER).refreshToken();

		MvcResult result = this.mockMvc.perform(get("/api/v1/accounts/check-email")
						.param("email", "au35-someone@example.com")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + refreshToken))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value("A002"))
				.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE, INVALID_TOKEN_챌린지))
				.andReturn();

		assertThat(result.getHandler()).as("필터가 끊었다 — 핸들러를 고르지 않았다").isNull();
	}

	/**
	 * 재발급이 본문의 Refresh Token 을 거부한 401 에는 싣지 않는다 — 정본이 받아들인 예외다
	 * (sp-docs/api-contract.md §2.1·§8.5). 같은 코드의 {@code BusinessException} 이라 처리기가 코드로 실으면
	 * 여기서 빨개진다. 경우는 sp-docs/plan/phase2-auth-member.md AU-34 검증표의 재발급 줄이 든 것과 만료다
	 * ({@link 재발급_본문_거부}).
	 */
	@ParameterizedTest(name = "{0}")
	@EnumSource(재발급_본문_거부.class)
	@DisplayName("Authorization 없이 재발급이 본문을 거부한 401 은 WWW-Authenticate 를 싣지 않는다")
	void 재발급이_본문을_거부한_401_은_챌린지를_싣지_않는다(재발급_본문_거부 경우) throws Exception {
		this.mockMvc.perform(post("/api/v1/auth/reissue")
						.contentType(MediaType.APPLICATION_JSON)
						.content(재발급_본문(경우)))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error.code").value(경우.code))
				.andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
	}

	/**
	 * 로그인이 본문을 거부한 401 에도 싣지 않는다 — 정본이 받아들인 예외다 (sp-docs/api-contract.md §2.1·§8.5).
	 * 401 이면 모두 싣는 구현이 여기서 빨개진다.
	 */
	@Test
	@DisplayName("Authorization 없이 없는 이메일로 로그인한 401 AU003 은 WWW-Authenticate 를 싣지 않는다")
	void 로그인이_본문을_거부한_401_은_챌린지를_싣지_않는다() throws Exception {
		String email = "au34-nobody@example.com";
		try {
			this.mockMvc.perform(post("/api/v1/auth/login")
							.contentType(MediaType.APPLICATION_JSON)
							.content("{\"email\": \"" + email + "\", \"password\": \"Passw0rd!\"}"))
					.andExpect(status().isUnauthorized())
					.andExpect(jsonPath("$.error.code").value("AU003"))
					.andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
		} finally {
			// 없는 이메일의 실패도 login_attempt 에 센다 (sp-docs/api-contract.md §2.1). 그 행을 남기지 않는다 —
			// 테스트 클래스들이 H2 하나를 나눠 쓴다 (sp-docs/tech-stack.md §5.3)
			this.jdbcTemplate.update("delete from login_attempt where email_key = ?", LoginAttempt.emailKeyOf(email));
		}
	}

	// --- CORS (sp-docs/security.md §1.1) ---

	@Test
	@DisplayName("CORS 의 메서드·헤더·allowCredentials·노출 헤더가 정본 값이고 * 가 없다")
	void cors_설정값이_정본과_일치한다() {
		assertThat(this.corsConfigurationSource).isInstanceOf(UrlBasedCorsConfigurationSource.class);
		CorsConfiguration configuration =
				((UrlBasedCorsConfigurationSource) this.corsConfigurationSource)
						.getCorsConfigurations().get("/**");

		assertThat(configuration).isNotNull();
		assertThat(configuration.getAllowedOrigins()).isNotEmpty().doesNotContain("*");
		assertThat(configuration.getAllowedOriginPatterns()).isNullOrEmpty();
		assertThat(configuration.getAllowedMethods())
				.containsExactlyInAnyOrder("GET", "POST", "PATCH", "DELETE");
		assertThat(configuration.getAllowedHeaders())
				.containsExactlyInAnyOrder("Authorization", "Content-Type");
		assertThat(configuration.getAllowCredentials())
				.as("토큰을 Authorization 헤더로 보내므로 쿠키를 허용할 이유가 없다")
				.isFalse();
		assertThat(configuration.getExposedHeaders())
				.as("노출하지 않으면 브라우저가 Retry-After 를 스크립트에 숨겨 화면이 429 뒤 언제 다시 할지 "
						+ "말할 수 없다 (sp-docs/security.md §1.1)")
				.containsExactly("Retry-After");
	}

	@Test
	@DisplayName("허용 오리진에 * 가 들어오면 기동이 실패한다")
	void cors_에_와일드카드를_주면_기동_실패한다() {
		SecurityConfig securityConfig = new SecurityConfig(this.securityErrorResponder);

		assertThatThrownBy(() -> securityConfig.corsConfigurationSource(List.of(ALLOWED_ORIGIN, "*")))
				.as("값이 환경에서 오므로 * 금지를 지키는 지점은 여기뿐이다")
				.isInstanceOf(IllegalStateException.class);
		assertThatThrownBy(() -> securityConfig.corsConfigurationSource(List.of()))
				.isInstanceOf(IllegalStateException.class);
	}

	@Test
	@DisplayName("화이트리스트의 오리진은 preflight 를 통과하고 그 밖의 오리진은 막힌다")
	void cors_preflight() throws Exception {
		this.mockMvc.perform(options("/api/v1/auth/login")
						.header(HttpHeaders.ORIGIN, ALLOWED_ORIGIN)
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ALLOWED_ORIGIN));

		this.mockMvc.perform(options("/api/v1/auth/login")
						.header(HttpHeaders.ORIGIN, "http://not-allowed.example")
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
				.andExpect(status().isForbidden());
	}

	/**
	 * CORS 처리가 거부한 요청은 공통 응답 형식(sp-docs/api-contract.md §7)이 아닌 평문 403 을 받는다 —
	 * 정본이 받아들인 예외이고, 대상·응답·까닭은 sp-docs/security.md §1.1 이다. 모양은 프레임워크가
	 * 정하므로 판이 바뀌어 달라지면 그 문단이 거짓이 된다 — 상태·본문·{@code Content-Type}·
	 * {@code Access-Control-Allow-Origin} 가운데 하나가 달라지면 이 테스트가 빨개진다. 다른 CORS 헤더는
	 * 보지 않는다 — {@code Access-Control-Allow-Origin} 이 없으면 브라우저가 그 헤더들을 쓰지 않는다.
	 *
	 * <p>업무 경로로 보낸다 — 메서드를 가리지 않고 연 경로({@code /actuator/health} 등)는 CORS 를
	 * MVC 에만 둔 배치에서도 같은 403 이라, 그 경로로는 그 배치를 가려내지 못한다.
	 */
	@Test
	@DisplayName("허용하지 않은 오리진의 preflight 는 평문 403 이고 Content-Type·Access-Control-Allow-Origin 이 없다")
	void cors_가_거부한_preflight_는_평문_403_이다() throws Exception {
		this.mockMvc.perform(options("/api/v1/auth/login")
						.header(HttpHeaders.ORIGIN, "http://not-allowed.example")
						.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
				.andExpect(cors_거부_응답());
	}

	/**
	 * CORS 처리는 토큰 검사보다 앞이다 (sp-docs/security.md §1.1). 디코더가 거부하는 토큰을 실어
	 * preflight 없이 보낸 실제 요청(브라우저가 아닌 클라이언트의 꼴)이 위와 같은 403 이다 — 토큰 검사가
	 * 앞이면 401 {@code A002} 가 된다. 유효한 토큰은 어느 순서로든 토큰 검사를 지나므로 이 순서를 가리지
	 * 못한다.
	 *
	 * <p>핸들러와 요청 수 카운터에 닿지 않는다는 것은 여기서 단언하지 않는다 — 까닭은
	 * sp-docs/plan/phase2-auth-member.md 의 AU-33 이 적는다.
	 */
	@Test
	@DisplayName("허용하지 않은 오리진의 요청은 틀린 토큰을 실어도 401 이 아니라 같은 403 이다")
	void cors_처리는_토큰_검사보다_앞이다() throws Exception {
		this.mockMvc.perform(get("/api/v1/accounts/me")
						.header(HttpHeaders.ORIGIN, "http://not-allowed.example")
						.header(HttpHeaders.AUTHORIZATION, authorizationOf(거부되는_토큰.JWT_아님)))
				.andExpect(cors_거부_응답());
	}

	// --- 기능 단계가 쓸 빈 (sp-docs/plan/phase1.md §4 AU-04 "의존성 빈 선제 준비") ---

	@Test
	@DisplayName("AccountService·AuthService 가 쓸 빈이 이 항목 완료 시점에 전부 있다")
	void 기능_단계가_쓸_빈이_준비되어_있다() {
		// 하나라도 없으면 AU-05 이후가 기반 경로를 고쳐야 해서 막힌다 (§2.1)
		assertThat(this.applicationContext.getBean(AccountRepository.class)).isNotNull();
		assertThat(this.applicationContext.getBean(AccountReader.class)).isNotNull();
		assertThat(this.applicationContext.getBean(PasswordEncoder.class))
				.as("BCrypt strength 10 (sp-docs/security.md §1)")
				.isInstanceOf(BCryptPasswordEncoder.class);
		assertThat(this.applicationContext.getBean(JwtTokenProvider.class)).isNotNull();
		assertThat(this.applicationContext.getBean(RefreshTokenRepository.class)).isNotNull();
	}

	private String bearerToken() {
		return "Bearer " + this.jwtTokenProvider.issue(7L, Role.ADMIN).accessToken();
	}

	private String authorizationOf(거부되는_토큰 token) {
		return switch (token) {
			// RFC 6750 의 b64token 문법 위반 — 리졸버가 디코더 앞에서 끊는다 (§8.5 의 블록인용)
			case 문법_위반 -> "Bearer not!a!token";
			// 문법은 맞지만 JWT 가 아니다
			case JWT_아님 -> "Bearer notajwt";
			case 서명_불일치 -> "Bearer " + TestTokens.tamperSignature(
					this.jwtTokenProvider.issue(7L, Role.USER).accessToken());
			// 한 시간 전에 만료됐다. 만료 폭은 픽스처 산수이고 정책값이 아니다 — 디코더의 기본
			// clock skew 60초보다 충분히 과거면 된다
			case 만료 -> "Bearer " + TestTokens.signed(this.jwtEncoder, 7L, Role.USER,
					Instant.now().minus(Duration.ofHours(2)), Duration.ofHours(1));
		};
	}

	/**
	 * 서명은 맞고 {@code sub}·{@code role} 을 주어진 문자열 그대로 실은 토큰이다 — claim 계약(sp-docs/api-contract.md
	 * §6) 밖의 값을 싣는 데 쓴다. 그 밖의 claim 은 발급 경로({@code JwtTokenProvider#issue})와 같게 두고 서명은
	 * 애플리케이션의 키로 한다 — 그래야 서명 검증을 지나 그 claim 을 해석하는 자리에 닿는다. 유효 시간은 픽스처
	 * 산수이고 정책값이 아니다.
	 */
	private String 서명한_토큰(String subject, String role) {
		return 서명한_토큰(subject, role, JwtTokenProvider.ISSUER);
	}

	/** 위와 같고 {@code iss} 도 주어진 문자열 그대로 싣는다 — {@code null} 이면 {@code iss} 를 싣지 않는다. */
	private String 서명한_토큰(String subject, String role, String issuer) {
		Instant issuedAt = Instant.now().truncatedTo(ChronoUnit.SECONDS);
		JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
				.subject(subject)
				.claim(JwtTokenProvider.CLAIM_ROLE, role);
		if (issuer != null) {
			claims.issuer(issuer);
		}
		claims.issuedAt(issuedAt)
				.expiresAt(issuedAt.plus(Duration.ofMinutes(30)));
		JwsHeader jwsHeader = JwsHeader.with(SignatureAlgorithm.RS256).build();
		return this.jwtEncoder.encode(JwtEncoderParameters.from(jwsHeader, claims.build())).getTokenValue();
	}

	/** 그 경우의 재발급 본문. {@code refreshToken} 이 없는 경우는 빈 객체다. */
	private String 재발급_본문(재발급_본문_거부 경우) {
		String refreshToken = switch (경우) {
			case REFRESH_TOKEN_없음 -> null;
			case 행에_없는_문자열 -> "notajwt";
			case 만료 -> 만료된_세션을_심는다();
			case 행에_없는_JWT -> 서명한_토큰("not-a-number", Role.USER.name());
			case 행에_없는_난수 -> this.jwtTokenProvider.issue(7L, Role.USER).refreshToken();
		};
		if (경우 != 재발급_본문_거부.REFRESH_TOKEN_없음 && 경우 != 재발급_본문_거부.만료) {
			assertThat(this.jdbcTemplate.queryForObject(
					"select count(*) from refresh_token where token = ? or previous_token = ?",
					Integer.class, refreshToken, refreshToken))
					.as("전제: 어느 행의 token·previous_token 과도 다른 값이다")
					.isZero();
		}
		return refreshToken == null ? "{}" : "{\"refreshToken\": \"" + refreshToken + "\"}";
	}

	/**
	 * 만료된 세션을 심고 그 Refresh Token 을 돌려준다 — 그 행의 {@code expires_at} 이 한 시간 전이라 판정 시각(앱 시계 — 이
	 * 테스트에서는 시스템 시계다)이 그 뒤다 (sp-docs/requirements/member.md §6.0). 만료 폭은 픽스처 산수다. 토큰은 발급 경로로
	 * 만든다. 계정과 행은 {@link #만료된_세션을_지운다} 가 지운다.
	 */
	private String 만료된_세션을_심는다() {
		Account account = this.accountRepository.saveAndFlush(Account.builder()
				.email(만료된_세션의_이메일)
				.password("test-not-a-hash-encoded-password")
				.build());
		String refreshToken = this.jwtTokenProvider.issue(account.getId(), Role.USER).refreshToken();
		this.refreshTokenRepository.saveAndFlush(RefreshToken.builder()
				.accountId(account.getId())
				.token(refreshToken)
				.expiresAt(LocalDateTime.now().minusHours(1))
				.build());
		return refreshToken;
	}

	/**
	 * 이 테스트가 싣는 토큰. 각 줄과 그 코드는 sp-docs/api-contract.md §8.5 의 표, 메시지는 §8.1, 챌린지는 §8.5 의
	 * 「{@code WWW-Authenticate}」 표다.
	 */
	enum 거부되는_토큰 {

		문법_위반("A001", "인증이 필요합니다.", A001_챌린지),
		JWT_아님("A002", "유효하지 않은 토큰입니다.", INVALID_TOKEN_챌린지),
		서명_불일치("A002", "유효하지 않은 토큰입니다.", INVALID_TOKEN_챌린지),
		만료("A003", "만료된 토큰입니다.", INVALID_TOKEN_챌린지);

		private final String code;
		private final String message;
		private final String challenge;

		거부되는_토큰(String code, String message, String challenge) {
			this.code = code;
			this.message = message;
			this.challenge = challenge;
		}

	}

	/**
	 * 재발급이 본문의 Refresh Token 을 거부한 경우 — sp-docs/plan/phase2-auth-member.md AU-34 검증표의 재발급 줄이 든
	 * 것과, 그 줄에 없는 만료({@code A003})다. 코드는 sp-docs/api-contract.md §2.1·§8.5 다.
	 *
	 * <p>재발급은 값의 꼴을 보지 않고 저장된 행과 대조한다 (sp-docs/requirements/member.md §6.0). 그래서 꼴이 다른 세 값 — JWT 가
	 * 아닌 문자열, 지금 키로 서명했지만 {@code sub} 가 숫자가 아닌 JWT, 발급 경로가 만든 꼴의 난수 — 이 모두 어느 행과도 맞지 않는
	 * 값으로 같은 {@code A002} 를 받는다. AU-35 앞에서는 셋을 디코딩·{@code sub} 해석·세션 조회가 따로 거부했다. 만료는 그
	 * 행의 {@code expires_at} 이 정하고 코드가 달라 둔다 — 처리기가 하위형이 아니라 그 코드로 싣는 구현이 여기서 빨개진다
	 * (AU-34 의 리뷰 1라운드). 탈퇴·저장값 불일치는 어느 행에도 없는 값과 같은 메서드({@code AuthService#invalidToken})가 만든
	 * 예외로 거부해 따로 두지 않는다.
	 */
	enum 재발급_본문_거부 {

		/** {@code AuthService#reissue} 의 첫 검사 — 본문에 토큰이 없다. */
		REFRESH_TOKEN_없음("A001"),
		/** 어느 행에도 없는 값 — JWT 가 아닌 문자열이다. */
		행에_없는_문자열("A002"),
		/** 저장된 행의 지금 토큰이고, 판정 시각이 그 행의 {@code expires_at} 보다 뒤다. */
		만료("A003"),
		/** 어느 행에도 없는 값 — 지금 키로 서명했고 {@code sub} 가 숫자가 아닌 JWT 다. */
		행에_없는_JWT("A002"),
		/** 어느 행에도 없는 값 — 발급 경로가 만든 꼴의 난수다. */
		행에_없는_난수("A002");

		private final String code;

		재발급_본문_거부(String code) {
			this.code = code;
		}

	}

	/**
	 * {@code iss} 가 계약값({@code auth-service} — sp-docs/api-contract.md §6)이 아니거나 없는 토큰과 그것을 보낼 경로 —
	 * sp-docs/plan/phase2-auth-member.md 의 AU-37 검증표의 줄이다. 그 밖의 claim 은 계약대로다. 정본은 글자가 하나라도 다르면
	 * 계약 위반으로 정한다(대소문자·공백도). 포함만 보는 구현(예: {@code contains})은 끝 공백과 URL 꼴이 함께 잡는다.
	 */
	enum 계약_밖의_iss {

		/** 다른 값 — {@code iss} 를 보지 않는 구현이 받는다. */
		다른_값("/api/v1/accounts/me", "other-issuer"),
		/** {@code iss} 가 없다 — 값이 있을 때만 보는 구현을 잡는다. */
		없음("/api/v1/accounts/me", null),
		/** 대소문자만 다르다 — 대소문자를 접어 견주는 구현을 잡는다. */
		대소문자만_다름("/api/v1/accounts/me", "AUTH-SERVICE"),
		/** 계약값 뒤에 공백 하나 — 다듬어 견주는 구현과 앞부분만 견주는 구현(예: {@code startsWith})을 잡는다. */
		끝_공백("/api/v1/accounts/me", "auth-service "),
		/**
		 * URL 꼴 — 뒷부분만 견주는 구현(예: {@code endsWith})을 잡는다. 업무 코드 없이 {@code @CurrentAccount} 만 받는 프로브
		 * 경로({@link CurrentAccountProbeController})로 보내, 판정을 인자 해석이 아닌 업무 핸들러에 둔 구현도 잡는다.
		 */
		URL_꼴("/test/current-account", "https://auth-service");

		private final String path;
		/** {@code null} 이면 {@code iss} 를 싣지 않는다. */
		private final String issuer;

		계약_밖의_iss(String path, String issuer) {
			this.path = path;
			this.issuer = issuer;
		}

	}

	private void assertNoSession(MvcResult result) {
		assertThat(result.getRequest().getSession(false))
				.as("SessionCreationPolicy.STATELESS 인데 세션이 생겼다")
				.isNull();
		assertThat(result.getResponse().getHeaders(HttpHeaders.SET_COOKIE))
				.noneSatisfy(value -> assertThat(value).contains("JSESSIONID"));
	}

	/** 인가를 지난 뒤의 상태는 핸들러가 정하므로 "200"이 아니라 "401 이 아님"으로 단언한다. */
	private static ResultMatcher notUnauthorized() {
		return result -> assertThat(result.getResponse().getStatus())
				.as("인가 규칙이 빠지면 Boot 기본 동작으로 401 이 된다 (sp-docs/security.md §5.1.1)")
				.isNotEqualTo(HttpStatus.UNAUTHORIZED.value());
	}

	/**
	 * CORS 처리가 거부한 요청의 응답 (sp-docs/security.md §1.1) — 403, 본문은 평문
	 * {@code Invalid CORS request} 그대로, {@code Content-Type} 과 {@code Access-Control-Allow-Origin}
	 * 이 없다. 적은 차례대로 보고 처음 어긋난 것에서 멈춘다.
	 */
	private static ResultMatcher cors_거부_응답() {
		return ResultMatcher.matchAll(
				status().isForbidden(),
				content().string("Invalid CORS request"),
				header().doesNotExist(HttpHeaders.CONTENT_TYPE),
				header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
	}

	/** 프로브 컨트롤러를 이 컨텍스트에만 등록한다 ({@link CurrentAccountProbeController} 주석 참조). */
	@TestConfiguration
	static class ProbeControllerConfig {

		@Bean
		CurrentAccountProbeController currentAccountProbeController() {
			return new CurrentAccountProbeController();
		}

	}

}
