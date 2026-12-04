package com.example.auth.global.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import ch.qos.logback.classic.LoggerContext;
import java.util.stream.Stream;
import org.assertj.core.api.AbstractThrowableAssert;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.context.annotation.Configuration;

/**
 * 로그 문턱의 기동 가드({@link LoggingStartupGuard})의 등록과 순서를 실제 기동으로 본다 (sp-docs/plan/phase2-auth-member.md AU-26 의
 * (c)·AU-28 의 (b)). 단위 테스트({@code LoggingStartupGuardTest})는 {@code META-INF/spring.factories} 의 줄과 후처리기의 순서를 보지
 * 않는다.
 *
 * <p>운영 프로파일로 띄우며 {@code logging.config} 를 출처마다 준다 — 기동 인자, {@code spring.application.json}, 설정 파일. 기동
 * 인자는 후처리기보다 먼저 Environment 에 들어 등록을 가르고, {@code spring.application.json} 과 설정 파일의 값은 Boot 의 다른
 * 후처리기가 넣으므로 가드가 그 뒤에 도는 것도 가른다. 다른 이유의 실패와는 메시지로 가른다. 로깅의 초기화보다 먼저 도는 것은 이 테스트가
 * 아니라 후처리기라는 등록의 모양이 정한다 — Boot 는 후처리기를 부르는 리스너를 로깅 리스너보다 먼저 부른다.
 *
 * <p>판정이 저마다 다른 앱 설정의 키도 하나씩 기동 인자로 준다 — 참이면 막는 키, JPA 속성의 맵에서 이름으로 막는 키, 안의 이름과 무관하게
 * 막는 서블릿 컨텍스트의 초기화 파라미터다. 마지막 것 안에는 참이면 막는 키를 넣는다 — Boot 는 그 값을 가드가 돈 뒤에 Environment 에
 * 들인다.
 *
 * <p>테스트 프로파일을 함께 켜 메일의 정책값을 채우고, 운영 프로파일이 요구하는 메일 계정은 시험용 값으로 준다 — 메일의 기동 가드가 먼저
 * 걸리지 않게. 컨텍스트에는 빈 설정만 올린다.
 *
 * <p><b>가드의 등록을 뺀 변이에서는 기동이 끝까지 간다.</b> {@code logging.config} 의 값이 이 서비스의 logback 설정이고 다른 키는 logback
 * 설정을 바꾸지 않아, 로깅이 이미 초기화됐으면 Boot 는 그 파일을 읽지 않고, 초기화되지 않았으면 그 파일로 초기화한다 — 어느 쪽이든 빈
 * 컨텍스트가 뜨고, 테스트는 뜬 컨텍스트를 닫는다. 그 파일로 초기화했으면 운영 블록의 문턱이 공유 로거 컨텍스트에 걸리므로 끝날 때 뗀다
 * ({@link #공유_로거_컨텍스트에서_문턱을_뗀다()}). 가드가 기동을 멈추면 Boot 의 정리가 로깅의 초기화 표지를 지워, 다음에 새로 만드는
 * 컨텍스트가 로깅을 다시 초기화한다 (AU-26 의 (g)·(h)).
 */
class LoggingStartupGuardRegistrationTest {

	/** {@code logging.config} 에 주는 값 — 이 서비스의 logback 설정이다. 가드의 메시지에 없어야 한다. */
	private static final String LOGGING_CONFIG_VALUE = "classpath:logback-spring.xml";

	/** 가드의 실패 메시지가 싣는 말 — 다른 이유의 실패와 가른다. */
	private static final String GUARD_MESSAGE = "INFO 문턱이 막지 못하는 로그 출력을 켜는 설정이 있다";

	/**
	 * 끝날 때 공유 로거 컨텍스트에서 운영 블록의 문턱을 뗀다 — {@code ProdProfileTest} 와 같은 수단이다 (AU-26 의 (g)). 가드가 기동을
	 * 멈추면 문턱은 걸리지 않아 뗄 것이 없다.
	 */
	@AfterAll
	static void 공유_로거_컨텍스트에서_문턱을_뗀다() {
		LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();
		context.getTurboFilterList().removeIf(InfoThresholdLogFilter.class::isInstance);
	}

	static Stream<Arguments> logging_config_의_출처() {
		return Stream.of(
				Arguments.of("기동 인자", "--logging.config=" + LOGGING_CONFIG_VALUE),
				Arguments.of("spring.application.json",
						"--spring.application.json={\"logging\":{\"config\":\"" + LOGGING_CONFIG_VALUE + "\"}}"),
				Arguments.of("설정 파일",
						"--spring.config.additional-location=classpath:logging-startup-guard/logging-config.yml"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("logging_config_의_출처")
	@DisplayName("운영 프로파일의 실제 기동이 logging.config 를 어느 출처로 받아도 로그 문턱의 기동 가드의 메시지로 실패한다")
	void 운영_프로파일의_실제_기동이_가드의_메시지로_실패한다(String source, String argument) {
		가드의_실패를_단언한다(argument)
				.hasMessageContaining("logging.config")
				.hasMessageNotContaining(LOGGING_CONFIG_VALUE);
	}

	static Stream<Arguments> 앱_설정의_판정마다_키_하나() {
		return Stream.of(
				Arguments.of("--spring.jpa.show-sql=true", "spring.jpa.show-sql"),
				Arguments.of("--spring.jpa.properties.hibernate.show_sql=true",
						"spring.jpa.properties.hibernate.show_sql"),
				Arguments.of("--server.servlet.context-parameters.spring.jpa.show-sql=true",
						"server.servlet.context-parameters"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("앱_설정의_판정마다_키_하나")
	@DisplayName("운영 프로파일의 실제 기동이 앱 설정의 키를 판정마다 하나씩 받으면 로그 문턱의 기동 가드의 메시지로 실패한다")
	void 운영_프로파일의_실제_기동이_앱_설정의_판정마다_가드의_메시지로_실패한다(String argument, String key) {
		가드의_실패를_단언한다(argument)
				.hasMessageContaining(key);
	}

	/** 운영 프로파일로 빈 설정을 {@code argument} 와 함께 띄우고, 가드의 메시지로 실패했음을 본다. */
	private static AbstractThrowableAssert<?, ? extends Throwable> 가드의_실패를_단언한다(String argument) {
		SpringApplication application = new SpringApplication(EmptyConfiguration.class);
		application.setWebApplicationType(WebApplicationType.NONE);

		Throwable failure = catchThrowable(() -> application.run(
				"--spring.profiles.active=prod,test",
				"--spring.mail.username=logging-guard-test-user",
				"--spring.mail.password=logging-guard-test-password",
				argument).close());

		return assertThat(failure)
				.as("가드의 실패다 — 기동이 끝까지 가면 예외가 없고, 다른 쪽이 먼저 실패하면 예외가 감싸이거나 메시지가 가드의 것이 아니다")
				.isInstanceOf(IllegalStateException.class)
				.hasNoCause()
				.hasMessageContaining(GUARD_MESSAGE);
	}

	@Configuration(proxyBeanMethods = false)
	static class EmptyConfiguration {
	}

}
