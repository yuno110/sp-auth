package com.example.auth.global.error;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.example.auth.global.common.ApiResponse;
import com.example.auth.global.config.ClockConfig;
import com.example.auth.global.ratelimit.RateLimitConfig;
import com.example.auth.global.ratelimit.RateLimitExceededException;
import com.example.auth.global.ratelimit.RateLimitRule;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import org.springframework.web.multipart.MultipartFile;

/**
 * sp-docs/plan/phase1.md §4 AU-02 의 "검증" 표를 테스트로 옮긴 것이다. multipart 의 줄과 로그
 * 수준을 양쪽으로 묶는 단언은 sp-docs/plan/phase2-auth-member.md 의 AU-13 이 더했다
 * (sp-docs/conventions.md §6.1). 토큰 인증의 거부가 싣는 {@code WWW-Authenticate} 는 같은 계획의 AU-34 가
 * 더했다.
 *
 * <p>AU-02 에는 아직 컨트롤러가 없으므로 예외를 던질 대상을 이 테스트 안에 둔다. 중첩 클래스는
 * 컴포넌트 스캔 대상이 아니라 {@code @Import} 로 등록한다. {@code GlobalExceptionHandler} 는
 * {@code @WebMvcTest} 슬라이스가 {@code @RestControllerAdvice} 를 포함하므로 그대로 붙는다.
 *
 * <p>{@code addFilters = false} — SecurityConfig 는 AU-04 의 산출물이므로 지금은 Boot 의
 * 기본 필터 체인이 모든 요청에 인증을 요구한다. 여기서 검증하는 것은 예외 변환이고
 * 경로별 인가는 AU-04 의 {@code SecurityConfigTest} 가 본다.
 *
 * <p><b>{@code controllers} 로 슬라이스를 이 테스트의 컨트롤러 하나로 좁힌다.</b> 인자 없는
 * {@code @WebMvcTest} 는 업무 컨트롤러를 <i>전부</i> 올리면서 그 의존(서비스)은 올리지 않으므로,
 * AU-05 이후 컨트롤러가 생길 때마다 이 컨텍스트가 기동에 실패한다. 검증 대상은 예외 변환이고
 * 업무 컨트롤러는 그 대상이 아니다.
 *
 * <p><b>요청 수 제한기를 만드는 설정을 함께 올린다</b> (AU-19). {@code WebConfig} 와 그것이 등록하는 인터셉터는 슬라이스에
 * 들지만 그 인터셉터가 쓰는 제한기는 일반 {@code @Configuration} 이 만들어 슬라이스에 들지 않는다 (2026-11-17 AU-19 가
 * spring-boot-test-autoconfigure 3.5.16 의 {@code WebMvcTypeExcludeFilter} 로 읽었다). 제한기는 시각을 앱 시계에서 읽는다.
 */
@WebMvcTest(controllers = GlobalExceptionHandlerTest.ExceptionTestController.class)
@Import({GlobalExceptionHandlerTest.ExceptionTestController.class, RateLimitConfig.class, ClockConfig.class})
@AutoConfigureMockMvc(addFilters = false)
@ActiveProfiles("test")
class GlobalExceptionHandlerTest {

	@Autowired
	private MockMvc mockMvc;

	@Test
	@DisplayName("BusinessException(AU002) 은 409 와 AU002 로 변환된다")
	void 업무_예외_AU002() throws Exception {
		mockMvc.perform(get("/test/error/email-duplicated"))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.data").doesNotExist())
				.andExpect(jsonPath("$.error.code").value("AU002"))
				.andExpect(jsonPath("$.error.message").value("이미 사용 중인 이메일입니다."))
				.andExpect(jsonPath("$.error.fieldErrors", hasSize(0)));
	}

	/**
	 * 처리기가 낸 403 은 {@code WWW-Authenticate} 를 싣지 않는다 — 토큰을 거부한 것이 아니다
	 * (sp-docs/api-contract.md §8.5 의 「{@code WWW-Authenticate}」). 그 단언은 sp-docs/plan/phase2-auth-member.md
	 * 의 AU-34 가 더했다.
	 */
	@Test
	@DisplayName("BusinessException(A004) 은 403 과 A004 로 변환되고 WWW-Authenticate 를 싣지 않는다")
	void 업무_예외_A004() throws Exception {
		mockMvc.perform(get("/test/error/access-denied"))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.error.code").value("A004"))
				.andExpect(jsonPath("$.error.message").value("권한이 없습니다."))
				.andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
	}

	/**
	 * 토큰 인증의 거부({@link TokenAuthenticationException})는 그 코드의 챌린지 하나를 {@code WWW-Authenticate} 로
	 * 싣는다 (sp-docs/api-contract.md §8.5) — sp-docs/plan/phase2-auth-member.md 의 AU-34 다. 인자 해석의
	 * {@code A001} 은 HTTP 로 닿지 않아(필터가 먼저 끊는다) 처리기를 테스트 컨트롤러로 본다. 헤더의 값 목록이 그
	 * 하나와 같은지 본다.
	 *
	 * <p>로그는 다른 {@code BusinessException} 과 같은 {@code warn} 하나다 — 이 갈래가 ERROR 경보를 만들면
	 * 클라이언트의 흔한 실패가 원인이 서버에 있는 500 과 구별되지 않는다 (sp-docs/conventions.md §6.1).
	 */
	@Test
	@DisplayName("TokenAuthenticationException(A001) 은 401 A001 이고 WWW-Authenticate 가 Bearer realm=\"sp\" 하나이며 WARN 로그 하나만 남긴다")
	void 토큰_인증의_거부는_챌린지_하나를_싣고_WARN_이다() throws Exception {
		Logger handlerLogger = (Logger) LoggerFactory.getLogger(GlobalExceptionHandler.class);
		ListAppender<ILoggingEvent> appender = new ListAppender<>();
		appender.start();
		Level original = handlerLogger.getLevel();
		// 수집 결과가 주변 설정에 좌우되지 않게 수준을 이 테스트 안에서 정한다
		handlerLogger.setLevel(Level.TRACE);
		handlerLogger.addAppender(appender);
		try {
			mockMvc.perform(get("/test/error/token-authentication"))
					.andExpect(status().isUnauthorized())
					.andExpect(jsonPath("$.success").value(false))
					.andExpect(jsonPath("$.error.code").value("A001"))
					.andExpect(jsonPath("$.error.message").value("인증이 필요합니다."))
					.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE, "Bearer realm=\"sp\""));
		} finally {
			handlerLogger.detachAppender(appender);
			handlerLogger.setLevel(original);
			appender.stop();
		}

		assertThat(수집한_수준(appender))
				.as("WARN 하나여야 한다 — 비어 있으면 로그 수집이 안 된 것이고, ERROR 가 섞이면 이 갈래가 경보를 만든다")
				.containsExactly(Level.WARN);
	}

	@Test
	@DisplayName("@Valid 검증 실패는 400 C001 이고 fieldErrors 에 필드별 메시지가 담긴다")
	void 검증_실패는_C001() throws Exception {
		mockMvc.perform(post("/test/valid")
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"email\": \"not-an-email\", \"password\": \"\"}"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.error.code").value("C001"))
				.andExpect(jsonPath("$.error.message").value("잘못된 입력값입니다."))
				.andExpect(jsonPath("$.error.fieldErrors", hasSize(greaterThan(0))))
				.andExpect(jsonPath("$.error.fieldErrors[*].field").exists())
				.andExpect(jsonPath("$.error.fieldErrors[*].message").exists());
	}

	@Test
	@DisplayName("검증 실패 응답에 입력값이 되돌아오지 않는다")
	void 검증_실패는_입력값을_되돌려주지_않는다() throws Exception {
		MvcResult result = mockMvc.perform(post("/test/valid")
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"email\": \"not-an-email\", \"password\": \"s3cr3t-raw-password\"}"))
				.andExpect(status().isBadRequest())
				.andReturn();

		assertThat(result.getResponse().getContentAsString())
				.as("rejectedValue 를 담으면 비밀번호가 응답에 실린다")
				.doesNotContain("s3cr3t-raw-password");
	}

	/**
	 * AU-04 에서 고친 것이다. 이 핸들러가 없으면 {@code HttpMessageNotReadableException} 이
	 * 마지막 그물에 걸려 <b>500 {@code C005}</b> 가 됐다 — 클라이언트가 보낸 깨진 본문을 서버
	 * 장애로 보고하는 셈이다.
	 */
	@Test
	@DisplayName("깨진 JSON 본문은 400 C001 이고 본문이 응답에 되돌아오지 않는다")
	void 깨진_본문은_C001() throws Exception {
		MvcResult result = mockMvc.perform(post("/test/valid")
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"email\": \"a@example.com\", \"password\": \"s3cr3t-raw-password\""))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.error.code").value("C001"))
				.andExpect(jsonPath("$.error.message").value("잘못된 입력값입니다."))
				.andReturn();

		assertThat(result.getResponse().getContentAsString())
				.as("파싱 실패 메시지에는 본문 일부가 들어 있다. 그대로 내보내면 비밀번호가 실린다")
				.doesNotContain("s3cr3t-raw-password");
	}

	@Test
	@DisplayName("성공 응답은 success = true 이고 error 가 null 이다")
	void 성공_응답() throws Exception {
		mockMvc.perform(get("/test/success"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.success").value(true))
				.andExpect(jsonPath("$.data.value").value("ok"))
				.andExpect(jsonPath("$.error").isEmpty());
	}

	@Test
	@DisplayName("예상치 못한 RuntimeException 은 500 C005 이고 본문에 스택트레이스·SQL 이 없다")
	void 예상치_못한_예외는_C005() throws Exception {
		MvcResult result = mockMvc.perform(get("/test/error/unexpected"))
				.andExpect(status().isInternalServerError())
				.andExpect(jsonPath("$.error.code").value("C005"))
				.andExpect(jsonPath("$.error.message").value("서버 내부 오류가 발생했습니다."))
				.andReturn();

		assertThat(result.getResponse().getContentAsString())
				.as("예외 메시지를 그대로 내보내면 SQL·내부 정보가 새어 나간다 (§8.4)")
				.doesNotContain("select", "account", "com.example.auth", "java.lang");
	}

	@Test
	@DisplayName("파라미터 타입이 맞지 않으면 400 C002 다")
	void 타입_불일치는_C002() throws Exception {
		mockMvc.perform(get("/test/type-mismatch").param("id", "not-a-number"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error.code").value("C002"))
				.andExpect(jsonPath("$.error.message").value("잘못된 타입의 값입니다."));
	}

	@Test
	@DisplayName("지원하지 않는 HTTP 메서드는 405 C003 이다")
	void 지원하지_않는_메서드는_C003() throws Exception {
		mockMvc.perform(delete("/test/success"))
				.andExpect(status().isMethodNotAllowed())
				.andExpect(jsonPath("$.error.code").value("C003"))
				.andExpect(jsonPath("$.error.message").value("지원하지 않는 HTTP 메서드입니다."));
	}

	@Test
	@DisplayName("매핑되지 않은 경로는 404 C004 다")
	void 없는_경로는_C004() throws Exception {
		mockMvc.perform(get("/test/no-such-path"))
				.andExpect(status().isNotFound())
				.andExpect(jsonPath("$.error.code").value("C004"))
				.andExpect(jsonPath("$.error.message").value("요청한 리소스를 찾을 수 없습니다."));
	}

	/**
	 * 본문이 있는데 {@code Content-Type} 이 없다 — {@code HttpMediaTypeNotSupportedException}.
	 *
	 * <p><b>클라이언트 오류이므로 415 다</b> (sp-docs/api-contract.md §8.1). 이 핸들러가 없으면
	 * 마지막 그물에 걸려 <b>500 {@code C005}</b> 가 됐다 (실측).
	 */
	@Test
	@DisplayName("본문이 있는데 Content-Type 이 없으면 415 C006 이다")
	void content_type_없음은_C006() throws Exception {
		mockMvc.perform(post("/test/valid")
						.content("{\"email\": \"a@example.com\", \"password\": \"pw-1234\"}"))
				.andExpect(status().isUnsupportedMediaType())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.data").doesNotExist())
				.andExpect(jsonPath("$.error.code").value("C006"))
				.andExpect(jsonPath("$.error.message").value("지원하지 않는 미디어 타입입니다."))
				.andExpect(jsonPath("$.error.fieldErrors", hasSize(0)));
	}

	@Test
	@DisplayName("JSON 이 아닌 Content-Type 도 415 C006 이다")
	void json_이_아닌_content_type_은_C006() throws Exception {
		mockMvc.perform(post("/test/valid")
						.contentType(MediaType.TEXT_PLAIN)
						.content("{\"email\": \"a@example.com\", \"password\": \"pw-1234\"}"))
				.andExpect(status().isUnsupportedMediaType())
				.andExpect(jsonPath("$.error.code").value("C006"))
				.andExpect(jsonPath("$.error.message").value("지원하지 않는 미디어 타입입니다."));
	}

	/**
	 * {@code Accept} 로 JSON 을 받을 수 없다 — {@code HttpMediaTypeNotAcceptableException}.
	 *
	 * <p><b>응답 본문은 JSON 으로 내보낸다.</b> 요청이 받아 주지 않는 형식이지만, 협상에 맡기면
	 * 본문을 쓸 수 없어 이 핸들러의 응답 자체가 다시 실패한다. 공통 형식
	 * (sp-docs/api-contract.md §7)으로 코드를 알려 주는 쪽이 빈 406 보다 쓸모 있다.
	 */
	@Test
	@DisplayName("Accept 로 JSON 을 받을 수 없으면 406 C007 이다")
	void 받을_수_없는_accept_는_C007() throws Exception {
		mockMvc.perform(get("/test/success").accept(MediaType.APPLICATION_XML))
				.andExpect(status().isNotAcceptable())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.error.code").value("C007"))
				.andExpect(jsonPath("$.error.message").value("응답할 수 있는 형식이 없습니다."));
	}

	/**
	 * 크기 한도를 넘은 multipart — {@code MaxUploadSizeExceededException}.
	 *
	 * <p><b>예외를 테스트 컨트롤러가 직접 던진다.</b> 실서버에서는 서블릿 컨테이너가 한도를 집행할
	 * 때 이 예외가 나는데 {@code MockMvc} 는 그 한도를 거치지 않는다 (sp-docs/conventions.md §6.1
	 * 의 블록인용). 여기서 보는 것은 예외에서 코드로의 매핑이다.
	 *
	 * <p>{@code MultipartException} 의 하위 타입이다. 상위 타입의 핸들러만 있으면 이 요청이 400
	 * {@code C001} 이 되므로 413 {@code C008} 단언이 그 실수를 잡는다.
	 */
	@Test
	@DisplayName("multipart 크기 한도 위반은 413 C008 이고 fieldErrors 가 빈 배열이다")
	void multipart_크기_위반은_C008() throws Exception {
		mockMvc.perform(post("/test/multipart/too-large"))
				.andExpect(status().isPayloadTooLarge())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.data").doesNotExist())
				.andExpect(jsonPath("$.error.code").value("C008"))
				.andExpect(jsonPath("$.error.message").value("요청 크기가 허용 한도를 넘었습니다."))
				.andExpect(jsonPath("$.error.fieldErrors", hasSize(0)));
	}

	/** multipart 를 해석하지 못했다 — {@code MultipartException}. 위와 같은 이유로 직접 던진다. */
	@Test
	@DisplayName("해석할 수 없는 multipart 는 400 C001 이고 fieldErrors 가 빈 배열이다")
	void multipart_해석_실패는_C001() throws Exception {
		mockMvc.perform(post("/test/multipart/unparsable"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.error.code").value("C001"))
				.andExpect(jsonPath("$.error.message").value("잘못된 입력값입니다."))
				.andExpect(jsonPath("$.error.fieldErrors", hasSize(0)));
	}

	/**
	 * 필요한 파트가 없다 — {@code MissingServletRequestPartException}. 이 예외는 인자 해석에서
	 * 나므로 {@code MockMvc} 로 그대로 일으킨다.
	 */
	@Test
	@DisplayName("필요한 파트가 빠진 multipart 는 400 C001 이고 fieldErrors 가 빈 배열이다")
	void 파트_누락은_C001() throws Exception {
		mockMvc.perform(multipart("/test/multipart/part"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.error.code").value("C001"))
				.andExpect(jsonPath("$.error.message").value("잘못된 입력값입니다."))
				.andExpect(jsonPath("$.error.fieldErrors", hasSize(0)));
	}

	/**
	 * multipart 예외도 미디어 타입 예외와 같은 자리의 문제다 (sp-docs/conventions.md §6.1). 핸들러가
	 * 없던 때 실서버에서 크기 위반·경계 선언 없음·파트 중간에 끝난 본문이 모두 마지막 그물의 ERROR
	 * 로그를 남겼다 (AU-13 이 넣기 전에 쟀다). 클라이언트 오류이므로 {@code warn} 이다.
	 *
	 * <p><b>마지막 그물이 ERROR 를 남기는 것도 함께 단언한다</b> (같은 절의 「양쪽을 다
	 * 단언한다」). 클라이언트 오류가 ERROR 가 아닌 것만 보면 마지막 그물을 {@code warn} 으로 낮추는
	 * 변이가 잡히지 않는다.
	 *
	 * <p>수집한 수준을 한 묶음으로 합치면 어느 요청이 낸 것인지 알 수 없으므로, 요청 묶음마다
	 * 따로 모아 각 묶음에 단언을 붙인다.
	 */
	@Test
	@DisplayName("multipart 예외는 WARN 로그만 남기고 마지막 그물은 ERROR 로그를 남긴다")
	void multipart_예외는_WARN_이고_마지막_그물은_ERROR_다() throws Exception {
		Logger handlerLogger = (Logger) LoggerFactory.getLogger(GlobalExceptionHandler.class);
		ListAppender<ILoggingEvent> appender = new ListAppender<>();
		appender.start();
		Level original = handlerLogger.getLevel();
		// 수집 결과가 주변 설정에 좌우되지 않게 수준을 이 테스트 안에서 정한다
		handlerLogger.setLevel(Level.TRACE);
		handlerLogger.addAppender(appender);
		List<Level> multipart_수준;
		List<Level> 마지막_그물_수준;
		try {
			mockMvc.perform(post("/test/multipart/too-large"));
			mockMvc.perform(post("/test/multipart/unparsable"));
			mockMvc.perform(multipart("/test/multipart/part"));
			multipart_수준 = 수집한_수준(appender);

			appender.list.clear();
			mockMvc.perform(get("/test/error/unexpected"));
			마지막_그물_수준 = 수집한_수준(appender);
		} finally {
			handlerLogger.detachAppender(appender);
			handlerLogger.setLevel(original);
			appender.stop();
		}

		assertThat(multipart_수준)
				.as("셋 다 핸들러에 걸려야 한다. 비어 있으면 로그 수집이 안 된 것이다")
				.hasSize(3);
		assertThat(multipart_수준)
				.as("multipart 예외는 클라이언트 오류이므로 warn 이다 — ERROR 경보를 만들면 안 된다")
				.containsOnly(Level.WARN);
		assertThat(마지막_그물_수준)
				.as("마지막 그물을 warn 으로 낮추면 원인이 서버에 있는 500 이 ERROR 경보를 만들지 않는다")
				.containsExactly(Level.ERROR);
	}

	private static List<Level> 수집한_수준(ListAppender<ILoggingEvent> appender) {
		return appender.list.stream().map(ILoggingEvent::getLevel).toList();
	}

	/**
	 * 요청 수 제한을 넘은 요청 — {@code RateLimitExceededException} (sp-docs/security.md §10, sp-docs/api-contract.md §8.1 의
	 * {@code C009} 문단). 남은 초는 제한기가 정해 예외에 싣고 핸들러는 그 값을 {@code Retry-After} 로 옮긴다 — 그래서 두 값으로
	 * 본다. 남은 초를 정하는 법은 {@code RateLimiterTest} 가 본다.
	 */
	@ParameterizedTest(name = "Retry-After {0}")
	@ValueSource(longs = {37, 3600})
	@DisplayName("요청 수 제한 초과는 429 C009 이고 Retry-After 가 예외의 초이며 fieldErrors 가 빈 배열이다")
	void 요청_수_제한_초과는_C009(long seconds) throws Exception {
		mockMvc.perform(get("/test/error/rate-limited/" + seconds))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().string(HttpHeaders.RETRY_AFTER, Long.toString(seconds)))
				.andExpect(jsonPath("$.success").value(false))
				.andExpect(jsonPath("$.data").doesNotExist())
				.andExpect(jsonPath("$.error.code").value("C009"))
				.andExpect(jsonPath("$.error.message").value("요청이 너무 많습니다. 잠시 후 다시 시도해 주세요."))
				.andExpect(jsonPath("$.error.fieldErrors", hasSize(0)));
	}

	/**
	 * 요청 수 제한 초과는 클라이언트가 보낸 양의 문제라 {@code warn} 이다 (sp-docs/plan/phase2-auth-member.md AU-19 의 완료
	 * 기준). 마지막 그물에 떨어지면 ERROR 다 — 그쪽은 {@code multipart_예외는_WARN_이고_마지막_그물은_ERROR_다} 가 단언한다.
	 */
	@Test
	@DisplayName("요청 수 제한 초과는 WARN 로그 하나만 남긴다")
	void 요청_수_제한_초과는_WARN_이다() throws Exception {
		Logger handlerLogger = (Logger) LoggerFactory.getLogger(GlobalExceptionHandler.class);
		ListAppender<ILoggingEvent> appender = new ListAppender<>();
		appender.start();
		Level original = handlerLogger.getLevel();
		// 수집 결과가 주변 설정에 좌우되지 않게 수준을 이 테스트 안에서 정한다
		handlerLogger.setLevel(Level.TRACE);
		handlerLogger.addAppender(appender);
		try {
			mockMvc.perform(get("/test/error/rate-limited/37"));
		} finally {
			handlerLogger.detachAppender(appender);
			handlerLogger.setLevel(original);
			appender.stop();
		}

		assertThat(수집한_수준(appender))
				.as("핸들러에 걸려야 한다. 비어 있으면 로그 수집이 안 된 것이다")
				.containsExactly(Level.WARN);
	}

	/**
	 * <b>상태 코드보다 로그가 더 문제다</b> (sp-docs/api-contract.md §8.1). 마지막 그물은
	 * {@code log.error} 로 스택트레이스를 남기므로, 미디어 타입 예외가 거기로 떨어지면 흔한
	 * 클라이언트 실수가 ERROR 경보를 만들고 원인이 서버에 있는 500 과 구별되지 않는다.
	 *
	 * <p>상태 코드는 위 두 테스트가 본다. 여기서는 로그 수준만 본다.
	 */
	@Test
	@DisplayName("미디어 타입 예외 둘은 ERROR 로그를 남기지 않는다")
	void 미디어_타입_예외는_ERROR_로그를_남기지_않는다() throws Exception {
		Logger handlerLogger = (Logger) LoggerFactory.getLogger(GlobalExceptionHandler.class);
		ListAppender<ILoggingEvent> appender = new ListAppender<>();
		appender.start();
		Level original = handlerLogger.getLevel();
		// 수집 결과가 주변 설정에 좌우되지 않게 수준을 이 테스트 안에서 정한다
		handlerLogger.setLevel(Level.TRACE);
		handlerLogger.addAppender(appender);
		try {
			mockMvc.perform(post("/test/valid").content("{}"));
			mockMvc.perform(get("/test/success").accept(MediaType.APPLICATION_XML));
		} finally {
			handlerLogger.detachAppender(appender);
			handlerLogger.setLevel(original);
			appender.stop();
		}

		assertThat(appender.list)
				.as("둘 다 핸들러에 걸려야 한다. 비어 있으면 로그 수집이 안 된 것이다")
				.hasSize(2);
		assertThat(appender.list)
				.extracting(ILoggingEvent::getLevel)
				.as("클라이언트 실수가 ERROR 경보를 만들면 안 된다")
				.doesNotContain(Level.ERROR);
	}

	@RestController
	@RequestMapping("/test")
	static class ExceptionTestController {

		@GetMapping("/error/email-duplicated")
		void emailDuplicated() {
			throw new BusinessException(ErrorCode.EMAIL_DUPLICATED);
		}

		@GetMapping("/error/access-denied")
		void accessDenied() {
			throw new BusinessException(ErrorCode.ACCESS_DENIED);
		}

		/** 인자 해석이 인증이 없을 때 던지는 것과 같은 예외다 ({@code CurrentAccountArgumentResolver}). */
		@GetMapping("/error/token-authentication")
		void tokenAuthentication() {
			throw new TokenAuthenticationException(ErrorCode.UNAUTHORIZED);
		}

		@GetMapping("/error/unexpected")
		void unexpected() {
			throw new IllegalStateException("select password from account where email = 'a@example.com'");
		}

		@GetMapping("/type-mismatch")
		void typeMismatch(@RequestParam Long id) {
		}

		@GetMapping("/success")
		ApiResponse<Payload> success() {
			return ApiResponse.success(new Payload("ok"));
		}

		@PostMapping("/valid")
		ApiResponse<Payload> valid(@Valid @RequestBody SampleRequest request) {
			return ApiResponse.success(new Payload("ok"));
		}

		@PostMapping("/multipart/too-large")
		void multipartTooLarge() {
			throw new MaxUploadSizeExceededException(1024 * 1024);
		}

		@PostMapping("/multipart/unparsable")
		void multipartUnparsable() {
			throw new MultipartException("Failed to parse multipart servlet request");
		}

		@PostMapping("/multipart/part")
		ApiResponse<Payload> multipartPart(@RequestPart("file") MultipartFile file) {
			return ApiResponse.success(new Payload("ok"));
		}

		@GetMapping("/error/rate-limited/{seconds}")
		void rateLimited(@PathVariable long seconds) {
			throw new RateLimitExceededException(RateLimitRule.LOGIN, seconds);
		}

		record Payload(String value) { }

		record SampleRequest(
				@NotBlank @Email String email,
				@NotBlank String password
		) { }

	}

}
