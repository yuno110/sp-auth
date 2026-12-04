package com.example.auth.global.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import com.example.auth.support.TestRsaKeys;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.Environment;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * {@code application-prod.yml} 이 운영에서 꺼야 하는 것을 실제로 끄는지 본다
 * (sp-docs/plan/phase1.md §4 AU-11 의 "검증").
 *
 * <p><b>프로파일 순서는 지금 결과를 바꾸지 않는다.</b> {@code application-prod.yml} 과
 * {@code application-test.yml} 이 적는 키가 겹치지 않아 어느 순서로 선언해도 같은 설정으로
 * 해석된다 (실측). 그래서 DB 접속은 {@code application-test.yml} 의 H2 가 쓰이고
 * (sp-docs/tech-stack.md §5.3), {@code application-test.yml} 이 건드리지 않는 springdoc·로그
 * 설정은 {@code application-prod.yml} 의 값이 그대로 보인다.
 *
 * <p><b>{@code test} 를 나중에 적는 것은 안전장치다.</b> 뒤에 온 프로파일의 설정이 이기므로,
 * {@code application-prod.yml} 이 뒤에 환경값을 받는 datasource 설정을 갖게 되어 키가 겹치면
 * 그때 {@code test} 의 H2 가 이겨 이 테스트가 실제 DB 로 끌려가지 않는다.
 *
 * <p>운영 MySQL·실제 개인키에 의존하지 않으므로 다른 PC·CI 에서도 돈다.
 *
 * <p><b>SMTP 계정을 시험용 값으로 준다.</b> 운영 프로파일은 {@code spring.mail.username}·{@code password}
 * 가 둘 다 있어야 뜨고(메일 기동 가드, sp-docs/tech-stack.md §4.7), {@code application-test.yml} 은 둘을
 * 로컬 Mailpit 과 같은 빈 값으로 둔다. 이 컨텍스트는 운영의 배선 그대로 SMTP 발송기를 쓰지만 아무것도
 * 보내지 않는다 — SMTP 에 접속하지 않는다.
 *
 * <p><b>로그 문턱의 기동 가드를 지나 뜬다</b> (sp-docs/plan/phase2-auth-member.md AU-26 의 (f)). 그 가드
 * ({@link LoggingStartupGuard})는 이 컨텍스트에서 테스트 JVM 의 시스템 속성·환경변수·입력 인자를 본다 — 그 JVM 에 가드
 * 표(sp-docs/conventions.md §8.2)의 판정에 걸리는 설정을 주고 돌리면 이 컨텍스트는 뜨지 않는다.
 *
 * <p><b>운영 블록의 INFO 문턱에 기대지 않는다</b> (sp-docs/plan/phase2-auth-member.md AU-26 의 (g)). 테스트는 한 JVM 의
 * 로거 컨텍스트를 나눠 쓰고 Boot 는 로깅을 한 번 초기화하면 다시 하지 않아, 이 컨텍스트가 {@code logback-spring.xml} 의
 * 운영 블록을 읽는지는 어느 컨텍스트가 먼저 로깅을 초기화했느냐에 달렸다. 문턱의 판정과 설정 파일의 내용은
 * {@code InfoThresholdLogFilterTest}·{@code LogbackSpringConfigTest} 가 보고, 운영 프로파일의 실제 출력은 2026-12-02 에 I-16 이
 * 쟀다. 이 컨텍스트가 문턱을 걸었으면 끝날 때 뗀다 — 아래 {@link #공유_로거_컨텍스트에서_문턱을_뗀다()}.
 */
@SpringBootTest(properties = {
		"spring.mail.username=prod-profile-test-user",
		"spring.mail.password=prod-profile-test-password"})
@AutoConfigureMockMvc
@ActiveProfiles({"prod", "test"})
class ProdProfileTest {

	/** 개인키는 저장소 밖에 있다. 테스트가 실행 시점에 만든 키 페어를 쓴다. */
	@DynamicPropertySource
	static void jwtPrivateKey(DynamicPropertyRegistry registry) {
		TestRsaKeys.registerPrivateKeyLocation(registry);
	}

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private Environment environment;

	@Autowired
	private JavaMailSenderImpl javaMailSender;

	/**
	 * 끝날 때 공유 로거 컨텍스트에서 운영 블록의 문턱을 뗀다 (sp-docs/plan/phase2-auth-member.md AU-26 의 (g)). 이
	 * 컨텍스트가 먼저 로깅을 초기화했으면 문턱이 공유 컨텍스트에 남아, 뒤 테스트가 TRACE 로 잡으려는 줄이 빈다. 문턱이
	 * 걸리지 않았으면 뗄 것이 없다.
	 *
	 * <p><b>{@code @DirtiesContext} 로는 되지 않는다.</b> 컨텍스트가 닫힐 때 Boot 의 정리({@code cleanUp})는 초기화의
	 * 표지와 Boot 가 기동 동안 건 막음 필터를 지우지만 설정 파일이 건 TurboFilter 는 떼지 않고, 캐시된 컨텍스트를 다시 쓰는
	 * 뒤 테스트는 로깅을 다시 초기화하지 않는다 (2026-11-30 spring-boot 3.5.16 의 {@code LogbackLoggingSystem} javap). 문턱이
	 * 남지 않았는지는 {@code LogbackSpringConfigTest} 의 「남지 않음」 단언이 본다.
	 */
	@AfterAll
	static void 공유_로거_컨텍스트에서_문턱을_뗀다() {
		LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();
		context.getTurboFilterList().removeIf(InfoThresholdLogFilter.class::isInstance);
	}

	/**
	 * {@code /swagger-ui.html} 과 {@code /v3/api-docs} 를 함께 본다. UI 만 꺼도 후자가 열려
	 * 있으면 전체 엔드포인트 목록을 얻을 수 있다.
	 *
	 * <p>{@code SecurityConfig} 는 두 경로를 {@code permitAll} 로 두므로 — 경로별 인가는
	 * 프로파일을 모른다 — 404 를 만드는 것은 springdoc 쪽 설정이다.
	 */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {"/swagger-ui.html", "/swagger-ui/index.html", "/v3/api-docs"})
	@DisplayName("prod 프로파일에서 API 문서 경로가 404 다")
	void prod_에서_api_문서가_닫힌다(String path) throws Exception {
		this.mockMvc.perform(get(path))
				.andExpect(status().isNotFound())
				.andExpect(jsonPath("$.error.code").value("C004"));
	}

	/**
	 * SQL 로그는 로컬 프로파일만 ON 이다 (sp-docs/nfr.md §5). 바인드 로거에 실리는 것은 인코딩된
	 * 비밀번호 해시이고, 그 값 줄은 TRACE 다 (sp-docs/security.md §1.2). 운영에서 INFO 미만의 출력은
	 * {@code logback-spring.xml} 의 운영 블록의 문턱이 막고 (sp-docs/conventions.md §8.2), 두 로거의
	 * 고정은 그와 따로 남는다.
	 *
	 * <p><b>효과가 아니라 설정값을 단언한다.</b> 루트 수준 기본이 {@code INFO} 라
	 * {@code logging.level} 블록이 없어도 두 로거는 이미 조용하다 — 로거의 활성 여부를 보는
	 * 단언은 블록이 사라진 것을 잡지 못한다. 운영에서는 문턱도 두 로거의 DEBUG·TRACE 줄을 막아,
	 * 효과로는 블록이 있는지 더욱 갈리지 않는다.
	 */
	@Test
	@DisplayName("prod 프로파일에서 SQL 로그와 바인드 파라미터 로그가 꺼진다")
	void prod_에서_sql_로그가_꺼진다() {
		assertThat(this.environment.getProperty("spring.jpa.show-sql", Boolean.class))
				.isFalse();
		assertThat(this.environment.getProperty("logging.level.org.hibernate.SQL"))
				.as("Hibernate 는 SQL 을 DEBUG 로 남긴다")
				.isEqualTo("warn");
		assertThat(this.environment.getProperty("logging.level.org.hibernate.orm.jdbc.bind"))
				.as("바인드 파라미터는 TRACE 로 남는다 — 실리는 것은 인코딩된 비밀번호 해시다")
				.isEqualTo("warn");
	}

	/**
	 * 위 두 값이 <b>로거에 실제로 걸린다</b> — auth 가 {@code logback-spring.xml} 을 가진 뒤에도 {@code logging.level.*} 는
	 * Boot 가 그 파일 뒤에 적용한다 (sp-docs/tech-stack.md §4.8, sp-docs/plan/phase2-auth-member.md AU-25 의 완료 기준).
	 * 속성값만 보는 위 테스트는 파일이 속성을 덮어도 녹색이다.
	 *
	 * <p>로거에 직접 걸린 수준({@code getLevel()})을 본다 — 걸리지 않았으면 {@code null} 이다. 물려받은 유효 수준은 루트의
	 * INFO 라 블록이 사라져도 SQL·바인드 줄이 나가지 않아 효과로는 갈리지 않는다.
	 */
	@Test
	@DisplayName("prod 프로파일의 SQL·바인드 로거 수준이 logback-spring.xml 뒤에도 로거에 걸린다")
	void prod_의_로거_수준이_설정_파일_뒤에도_걸린다() {
		LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();

		assertThat(context.getLogger("org.hibernate.SQL").getLevel()).isEqualTo(Level.WARN);
		assertThat(context.getLogger("org.hibernate.orm.jdbc.bind").getLevel()).isEqualTo(Level.WARN);
	}

	/**
	 * 운영은 SMTP 에 암호화 연결을 요구한다 (sp-docs/tech-stack.md §4.7 의 「암호화 연결」 줄,
	 * sp-docs/security.md §12). 설정 파일이 아니라 JavaMail 에 실제로 넘어가는 속성을 본다.
	 */
	@Test
	@DisplayName("prod 프로파일의 메일 속성이 STARTTLS 를 필수로 요구한다")
	void prod_에서_SMTP_암호화_연결을_요구한다() {
		assertThat(this.javaMailSender.getJavaMailProperties())
				.containsEntry("mail.smtp.starttls.enable", "true")
				.containsEntry("mail.smtp.starttls.required", "true");
	}

}
