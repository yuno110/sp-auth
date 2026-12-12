package com.example.auth.global.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.auth.support.TestRsaKeys;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * 필터의 진입점이 낸 401 의 {@code WWW-Authenticate} 를 내장 Tomcat 으로 본다 — sp-docs/plan/phase2-auth-member.md
 * AU-34 검증표의 내장 서버 줄이다. 값은 sp-docs/api-contract.md §8.5 의 「{@code WWW-Authenticate}」 표다.
 *
 * <p><b>내장 Tomcat 을 띄운다({@code RANDOM_PORT}).</b> 진입점({@link SecurityErrorResponder})은 본문을 직접 쓰고,
 * 본문을 쓴 뒤에 단 헤더는 응답이 커밋되어 서블릿 컨테이너가 버린다. {@code MockMvc} 는 그 헤더도 받으므로 본문보다
 * 먼저 싣는지를 보지 못한다 — 같은 응답의 나머지 줄은 {@code SecurityConfigTest} 가 {@code MockMvc} 로 본다.
 *
 * <p>헤더의 값 목록이 그 하나와 같은지 본다 — 헤더가 둘이 되거나 다른 속성이 붙으면 빨개진다. 기대값은 리터럴이다 —
 * {@code ErrorCode} 에서 읽으면 그 표가 틀려도 녹색이다.
 */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class SecurityErrorResponderTest {

	private static final ObjectMapper JSON = new ObjectMapper();

	@DynamicPropertySource
	static void jwtPrivateKey(DynamicPropertyRegistry registry) {
		TestRsaKeys.registerPrivateKeyLocation(registry);
	}

	@LocalServerPort
	private int port;

	@ParameterizedTest(name = "{0}")
	@MethodSource("필터가_거부하는_요청")
	@DisplayName("내장 서버에서도 필터가 거부한 401 은 그 코드의 WWW-Authenticate 하나를 싣는다")
	void 필터가_거부한_401_은_내장_서버에서도_챌린지_하나를_싣는다(
			String 경우, String authorization, String code, String challenge) throws Exception {
		HttpRequest.Builder request = HttpRequest.newBuilder(
				URI.create("http://localhost:" + this.port + "/api/v1/accounts/me")).GET();
		if (authorization != null) {
			request.header(HttpHeaders.AUTHORIZATION, authorization);
		}

		HttpResponse<String> response;
		try (HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
			response = client.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
		}

		assertThat(response.statusCode()).as(response.body()).isEqualTo(401);
		assertThat(JSON.readTree(response.body()).path("error").path("code").asText()).isEqualTo(code);
		assertThat(response.headers().allValues(HttpHeaders.WWW_AUTHENTICATE))
				.as("없으면 진입점이 싣지 않았거나 본문을 쓴 뒤에 실은 것이다")
				.containsExactly(challenge);
	}

	/** 토큰 없음은 {@code A001}, 디코더가 거부하는 토큰은 {@code A002} 다 (sp-docs/api-contract.md §8.5 의 표). */
	static Stream<Arguments> 필터가_거부하는_요청() {
		return Stream.of(
				Arguments.of("토큰 없음", null, "A001", "Bearer realm=\"sp\""),
				Arguments.of("JWT 가 아닌 토큰", "Bearer notajwt", "A002", "Bearer realm=\"sp\", error=\"invalid_token\""));
	}

}
