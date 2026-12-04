package com.example.auth.global.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ClassPathResource;

/**
 * 로그 문턱의 기동 가드 ({@link LoggingStartupGuard}, sp-docs/conventions.md §8.2, sp-docs/plan/phase2-auth-member.md AU-26 의
 * (b)·AU-28 의 (a)·(c)).
 *
 * <p><b>판정에 값을 건넨다.</b> Environment 는 지어낸 출처로만 만든다 — 테스트 JVM 의 시스템 속성(Gradle 이 준
 * {@code spring.profiles.active} 등)과 환경변수의 출처를 지어낸 것으로 바꾼다. JVM 의 시스템 속성·환경변수·입력 인자는 지어낸 맵과
 * 목록으로 준다. 테스트는 JVM 의 상태를 바꾸지 않는다. 기동 때 가드가 JVM 의 것을 넘기는지는 리뷰가, 등록과 순서는 실제 기동의 테스트
 * ({@code LoggingStartupGuardRegistrationTest})가 본다.
 *
 * <p><b>차원은 하나씩 바꾼다.</b> 한 줄은 다른 차원을 기본 꼴 — 운영 프로파일을 활성 프로파일로 켠 것, 시스템 속성 꼴,
 * {@code spring.datasource.url} 의 질의 — 로 두고 그 차원만 바꾼다. 곱으로 늘리지 않는다.
 *
 * <p><b>이름의 목록은 가드의 상수를 읽지 않는다</b> — sp-docs/conventions.md §8.2 의 가드 표와 AU-26·AU-28 의 「고치는 모양」, AU-26 의
 * JDK 표에서 옮겨 적었다. 가드의 목록에서 이름 하나를 뺀 변이가 그 이름의 줄에서 빨개지게.
 *
 * <p>값 자리에는 지어낸 표지({@link #MARKER})를 넣고, 실패한 줄마다 메시지에 표지가 없는 것을 본다 — 가드는 이름만 싣는다. 참이면 막는
 * 키의 값은 참과 거짓의 꼴이다.
 */
class LoggingStartupGuardTest {

	/** 값 자리에 넣는 지어낸 표지. 실패 메시지에 없어야 한다. */
	private static final String MARKER = "logging-guard-test-marker";

	/** 운영 프로파일의 이름 (sp-docs/conventions.md §8.2 의 운영 블록). */
	private static final String PROD = "prod";

	/** 질의를 붙이는 연결 URL 의 앞 — 호스트·포트·DB 는 application.yml 의 기본 URL 과 같다. */
	private static final String URL = "jdbc:mysql://localhost:3306/sp_auth";

	/** 다른 차원을 바꾸는 줄이 기본 꼴로 쓰는 시스템 속성의 키. */
	private static final String SYSTEM_PROPERTY = "javax.net.debug";

	/** Connector/J 의 자리·URL 의 꼴을 바꾸는 줄이 쓰는 진단 속성. */
	private static final String CONNECTOR_J_PROPERTY = "profileSQL";

	/** Hikari 가 드라이버에 넘기는 드라이버 속성의 자리. */
	private static final String DRIVER_PROPERTIES = "spring.datasource.hikari.data-source-properties";

	/** 값의 꼴과 이름의 꼴을 바꾸는 줄이 쓰는, 참이면 막는 키. */
	private static final String SHOW_SQL = "spring.jpa.show-sql";

	/** Boot 가 Hibernate 에 넘기는 JPA 속성의 자리. */
	private static final String JPA_PROPERTIES = "spring.jpa.properties";

	/** 배너로 찍을 파일을 고르는 키. */
	private static final String BANNER_LOCATION = "spring.banner.location";

	/** 서블릿 컨텍스트의 초기화 파라미터의 자리. */
	private static final String CONTEXT_PARAMETERS = "server.servlet.context-parameters";

	/** 입력 인자의 목록에 함께 넣는 {@code -D} — 값이 표지라, 가드가 입력 인자를 실으면 메시지에 표지가 보인다. */
	private static final String SYSTEM_PROPERTY_ARGUMENT = "-Dlogging.guard.test=" + MARKER;

	// --- 이름 — 가드 표의 키마다 ---

	/**
	 * 시스템 속성으로 읽는 가드 표의 키. log4j-api 의 키는 시스템 속성의 정규형({@code log4j2.provider})과 이름 그대로다.
	 * {@code hikaricp.configurationFile} 의 값은 표지라 그런 파일이 없다 — 파일이 없어도 실패한다. Hibernate 의 이름은 JPA 속성으로도
	 * 본다 — 그 자리는 {@link #JPA_속성의_이름마다_실패한다} 가 따로 준다.
	 */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {
			"org.springframework.boot.logging.LoggingSystem",
			"java.util.logging.config.file",
			"java.util.logging.config.class",
			"java.util.logging.manager",
			"log4j2.provider",
			"log4j.provider",
			"log4j2.loggerContextFactory",
			"jdk.httpclient.HttpClient.log",
			"jdk.internal.httpclient.debug",
			"hikaricp.configurationFile",
			"hibernate.show_sql",
			"hibernate.log_slow_query",
			"hibernate.session.events.log.LOG_QUERIES_SLOWER_THAN_MS",
			"hibernate.cfg_xml_file"})
	@DisplayName("운영 프로파일에서 가드 표의 시스템 속성 키가 있으면 실패하고 메시지가 그 이름을 말한다")
	void 가드_표의_시스템_속성_키마다_실패한다(String key) {
		Inputs inputs = new Inputs();
		inputs.systemProperties.put(key, MARKER);

		assertThat(failure(inputs)).contains(key);
	}

	/** JDK 가 표준 출력·표준 오류에 직접 쓰는 디버그 속성 — AU-26 의 JDK 표의 이름마다다. */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {
			"java.security.debug",
			"java.security.auth.debug",
			"javax.net.debug",
			"java.lang.invoke.MethodHandle.TRACE_INTERPRETER",
			"java.lang.invoke.MethodHandle.TRACE_METHOD_LINKAGE",
			"java.lang.invoke.MethodHandle.TRACE_RESOLVE",
			"java.lang.invoke.MethodHandle.LOG_LF_COMPILATION_FAILURE",
			"jdk.internal.foreign.UpcallLinker.DEBUG",
			"jdk.internal.vm.TranslatedException.debug",
			"jdk.module.boot.usePerfData",
			"jdk.proxy.debug",
			"jdk.tracePinnedThreads",
			"jdk.traceVirtualThreadLocals",
			"locale.resources.debug",
			"ntlm.debug",
			"resource.bundle.debug",
			"stackwalk.debug",
			"sun.misc.URLClassPath.debug",
			"jdk.net.URLClassPath.showIgnoredClassPathEntries",
			"sun.reflect.debugModuleAccessChecks",
			"sun.java2d.trace",
			"sun.java2d.renderer.verbose",
			"sun.java2d.renderer.trace",
			"sun.java2d.renderer.log",
			"sun.java2d.cmm.trace",
			"sun.java2d.d3d",
			"sun.java2d.opengl",
			"swing.logDoubleBufferingDisable",
			"sun.perflog",
			"sun.awt.nativedebug",
			"jdk.instrument.traceUsage",
			"com.sun.jndi.ldap.connect.pool.debug",
			"jdk.internal.httpclient.websocket.debug",
			"jdk.internal.httpclient.hpack.debug",
			"jdk.internal.httpclient.hpack.log.level",
			"jdk.internal.httpclient.monitorFlowDelegate",
			"java.rmi.server.logCalls",
			"sun.rmi.client.logCalls",
			"sun.rmi.server.logLevel",
			"sun.rmi.loader.logLevel",
			"sun.rmi.dgc.logLevel",
			"sun.rmi.transport.logLevel",
			"sun.rmi.transport.tcp.logLevel",
			"sun.rmi.server.exceptionTrace",
			"sun.rmi.log.debug",
			"sun.security.krb5.debug",
			"sun.security.jgss.debug",
			"sun.security.spnego.debug",
			"sun.security.nativegss.debug",
			"javax.sql.rowset.RowSetProvider.debug",
			"jaxp.debug",
			"xerces.debug",
			"sun.net.httpserver.debug"})
	@DisplayName("운영 프로파일에서 JDK 의 디버그 속성이 시스템 속성에 있으면 실패하고 메시지가 그 이름을 말한다")
	void JDK_의_디버그_속성마다_실패한다(String key) {
		Inputs inputs = new Inputs();
		inputs.systemProperties.put(key, MARKER);

		assertThat(failure(inputs)).contains(key);
	}

	/** log4j-api 가 JVM 의 환경변수에서 찾는 이름 — 정규형({@code LOG4J_PROVIDER} 등)과 이름 그대로다. */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {"LOG4J_PROVIDER", "LOG4J_LOGGER_CONTEXT_FACTORY", "log4j.provider", "log4j2.loggerContextFactory"})
	@DisplayName("운영 프로파일에서 log4j-api 의 공급자 이름이 JVM 의 환경변수에 있으면 실패하고 메시지가 그 이름을 말한다")
	void log4j_api_의_환경변수마다_실패한다(String name) {
		Inputs inputs = new Inputs();
		inputs.environmentVariables.put(name, MARKER);

		assertThat(failure(inputs)).contains(name);
	}

	/**
	 * Connector/J 의 진단 속성 — 「Debugging/Profiling」 묶음의 이름, {@code useConfigs}, {@code queryInterceptors}, 예외 메시지에 질의·서버
	 * 상태·스레드 덤프를 붙이는 속성마다다. 값은 표지라 {@code useConfigs} 의 값이 {@code fullDebug} 가 아니다 — 그래도 실패한다.
	 */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {
			"logger",
			"profilerEventHandler",
			"useNanosForElapsedTime",
			"maxQuerySizeToLog",
			"maxByteArrayAsHex",
			"profileSQL",
			"logSlowQueries",
			"slowQueryThresholdMillis",
			"slowQueryThresholdNanos",
			"autoSlowLog",
			"explainSlowQueries",
			"gatherPerfMetrics",
			"reportMetricsIntervalMillis",
			"logXaCommands",
			"traceProtocol",
			"enablePacketDebug",
			"packetDebugBufferSize",
			"useUsageAdvisor",
			"resultSetSizeThreshold",
			"autoGenerateTestcaseScript",
			"openTelemetry",
			"useConfigs",
			"queryInterceptors",
			"dumpQueriesOnException",
			"includeInnodbStatusInDeadlockExceptions",
			"includeThreadDumpInDeadlockExceptions"})
	@DisplayName("운영 프로파일에서 Connector/J 의 진단 속성이 연결 URL 에 있으면 실패하고 메시지가 그 이름과 자리를 말하며 URL 을 싣지 않는다")
	void Connector_J_의_진단_속성마다_실패한다(String name) {
		Inputs inputs = new Inputs();
		inputs.properties.put("spring.datasource.url", URL + "?" + name + "=" + MARKER);

		assertThat(failure(inputs)).contains(name, "spring.datasource.url").doesNotContain("localhost");
	}

	/** Boot 가 Hibernate 에 넘기는 JPA 속성에서 보는 이름. 값은 표지라 참도 URL 도 아니다 — 있으면 실패한다. */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {
			"hibernate.show_sql",
			"hibernate.log_slow_query",
			"hibernate.session.events.log.LOG_QUERIES_SLOWER_THAN_MS",
			"hibernate.cfg_xml_file",
			"hibernate.connection.url",
			"jakarta.persistence.jdbc.url",
			"javax.persistence.jdbc.url"})
	@DisplayName("운영 프로파일에서 가드 표의 이름이 JPA 속성에 있으면 실패하고 메시지가 그 이름과 자리를 말한다")
	void JPA_속성의_이름마다_실패한다(String name) {
		Inputs inputs = new Inputs();
		inputs.properties.put(JPA_PROPERTIES + "." + name, MARKER);

		assertThat(failure(inputs)).contains(name, JPA_PROPERTIES);
	}

	/**
	 * 서블릿 컨텍스트의 초기화 파라미터는 안의 이름을 가리지 않는다 — 가드 표의 이름도, 지어낸 이름도 하나만 있으면 실패한다.
	 */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {"spring.jpa.show-sql", "logging.guard.test"})
	@DisplayName("운영 프로파일에서 서블릿 컨텍스트의 초기화 파라미터가 있으면 안의 이름과 무관하게 실패하고 메시지가 그 자리를 말한다")
	void 서블릿_컨텍스트의_초기화_파라미터는_안의_이름과_무관하게_실패한다(String name) {
		Inputs inputs = new Inputs();
		inputs.properties.put(CONTEXT_PARAMETERS + "." + name, MARKER);

		assertThat(failure(inputs)).contains(CONTEXT_PARAMETERS);
	}

	// --- 참이면 막는 키 ---

	static Stream<String> 참이면_막는_키() {
		return Stream.of("server.tomcat.accesslog.enabled", "spring.mvc.log-resolved-exception", "spring.jpa.show-sql");
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("참이면_막는_키")
	@DisplayName("운영 프로파일에서 참이면 막는 키가 참이면 실패하고 메시지가 그 이름을 말한다")
	void 참이면_막는_키마다_참이면_실패한다(String key) {
		Inputs inputs = new Inputs();
		inputs.properties.put(key, "true");

		assertThat(failure(inputs)).contains(key);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("참이면_막는_키")
	@DisplayName("운영 프로파일에서 참이면 막는 키가 거짓이면 지나간다")
	void 참이면_막는_키마다_거짓이면_지나간다(String key) {
		Inputs inputs = new Inputs();
		inputs.properties.put(key, "false");

		passes(inputs);
	}

	/** 참의 꼴은 Boot 가 그 키를 참으로 읽는 꼴이다 — 대소문자와 앞뒤 공백을 가리지 않는다. */
	@ParameterizedTest(name = "[{0}]")
	@ValueSource(strings = {"TRUE", "on", "yes", "1", " true "})
	@DisplayName("운영 프로파일에서 참이면 막는 키가 참의 어느 꼴이어도 실패한다")
	void 참의_꼴마다_실패한다(String value) {
		Inputs inputs = new Inputs();
		inputs.properties.put(SHOW_SQL, value);

		assertThat(failure(inputs)).contains(SHOW_SQL);
	}

	@ParameterizedTest(name = "[{0}]")
	@ValueSource(strings = {"FALSE", "off", "no", "0"})
	@DisplayName("운영 프로파일에서 참이면 막는 키가 거짓의 어느 꼴이어도 지나간다")
	void 거짓의_꼴마다_지나간다(String value) {
		Inputs inputs = new Inputs();
		inputs.properties.put(SHOW_SQL, value);

		passes(inputs);
	}

	// --- 출처와 이름 꼴 ---

	static Stream<Arguments> logging_config_의_출처() {
		return Stream.of(
				given("설정 파일·기동 인자의 자리", inputs -> inputs.properties.put("logging.config", MARKER)),
				given("시스템 속성 꼴 (-Dlogging.config)", inputs -> inputs.springSystemProperties.put("logging.config", MARKER)),
				given("환경변수 꼴 (LOGGING_CONFIG)", inputs -> inputs.springEnvironmentVariables.put("LOGGING_CONFIG", MARKER)));
	}

	/** {@code logging.config} 는 Boot 의 로깅 리스너처럼 Environment 로 본다 — 그 출처의 꼴마다다. */
	@ParameterizedTest(name = "{0}")
	@MethodSource("logging_config_의_출처")
	@DisplayName("운영 프로파일에서 logging.config 가 Environment 의 어느 출처에 있어도 실패하고 메시지가 그 키를 말한다")
	void logging_config_는_Environment_의_출처마다_실패한다(String source, Consumer<Inputs> given) {
		Inputs inputs = new Inputs();
		given.accept(inputs);

		assertThat(failure(inputs)).contains("logging.config");
	}

	/**
	 * log4j-api 는 이름 그대로의 꼴({@code log4j.provider})을 {@code System.getenv(String)} 으로 찾는다. Windows 에서는 그 찾기가
	 * 대소문자를 가리지 않는다 — 가드가 대소문자 그대로 견주면 그 꼴을 놓친다.
	 */
	@Test
	@DisplayName("운영 프로파일에서 log4j-api 의 공급자 이름이 대소문자가 다른 환경변수로 있어도 실패한다")
	void log4j_api_의_환경변수는_대소문자를_가리지_않는다() {
		Inputs inputs = new Inputs();
		inputs.environmentVariables.put("LOG4J.PROVIDER", MARKER);

		assertThat(failure(inputs)).contains("LOG4J.PROVIDER");
	}

	static Stream<Arguments> 앱_설정의_이름_꼴() {
		return Stream.of(
				given("참이면 막는 키 — 환경변수 꼴, 하이픈을 밑줄로 바꾼 SPRING_JPA_SHOW_SQL", SHOW_SQL,
						inputs -> inputs.springEnvironmentVariables.put("SPRING_JPA_SHOW_SQL", "true")),
				given("참이면 막는 키 — 환경변수 꼴, 하이픈을 뺀 SPRING_JPA_SHOWSQL", SHOW_SQL,
						inputs -> inputs.springEnvironmentVariables.put("SPRING_JPA_SHOWSQL", "true")),
				given("참이면 막는 키 — 낙타 꼴 spring.jpa.showSql", SHOW_SQL,
						inputs -> inputs.properties.put("spring.jpa.showSql", "true")),
				given("spring.banner.location — 설정 파일·기동 인자의 자리", BANNER_LOCATION,
						inputs -> inputs.properties.put(BANNER_LOCATION, MARKER)),
				given("spring.banner.location — 환경변수 꼴 SPRING_BANNER_LOCATION", BANNER_LOCATION,
						inputs -> inputs.springEnvironmentVariables.put("SPRING_BANNER_LOCATION", MARKER)),
				given("JPA 속성 — 대괄호 꼴", "hibernate.show_sql",
						inputs -> inputs.properties.put(JPA_PROPERTIES + "[hibernate.show_sql]", MARKER)),
				given("JPA 속성 — 환경변수 꼴", "hibernate.connection.url",
						inputs -> inputs.springEnvironmentVariables.put(
								"SPRING_JPA_PROPERTIES_HIBERNATE_CONNECTION_URL", MARKER)),
				given("서블릿 컨텍스트의 초기화 파라미터 — 대괄호 꼴", CONTEXT_PARAMETERS,
						inputs -> inputs.properties.put(CONTEXT_PARAMETERS + "[logging.guard.test]", MARKER)),
				given("서블릿 컨텍스트의 초기화 파라미터 — 환경변수 꼴", CONTEXT_PARAMETERS,
						inputs -> inputs.springEnvironmentVariables.put(
								"SERVER_SERVLET_CONTEXTPARAMETERS_LOGGING_GUARD_TEST", MARKER)));
	}

	/**
	 * Boot 가 앱 설정을 읽을 때 같은 키로 보는 이름의 꼴이다. 대괄호 꼴은 Environment 에서 이름 하나로 찾으면 보이지 않는다 — 맵으로
	 * 바인드해야 Boot 와 같이 갈린다.
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("앱_설정의_이름_꼴")
	@DisplayName("운영 프로파일에서 앱 설정의 키가 Boot 가 읽는 이름의 어느 꼴로 있어도 실패하고 메시지가 그 키를 말한다")
	void 앱_설정의_이름_꼴마다_실패한다(String form, String name, Consumer<Inputs> given) {
		Inputs inputs = new Inputs();
		given.accept(inputs);

		assertThat(failure(inputs)).contains(name);
	}

	// --- Connector/J 의 자리 ---

	static Stream<Arguments> Connector_J_의_자리() {
		String url = URL + "?" + CONNECTOR_J_PROPERTY + "=" + MARKER;
		String query = "localhost:3306/sp_auth?" + CONNECTOR_J_PROPERTY + "=" + MARKER;
		return Stream.of(
				given("spring.datasource.url", "spring.datasource.url",
						inputs -> inputs.properties.put("spring.datasource.url", url)),
				given("spring.datasource.url — application.yml 의 DB_URL 자리표시자를 푼 값", "spring.datasource.url",
						inputs -> {
							inputs.applicationYml = true;
							inputs.springEnvironmentVariables.put("DB_URL", url);
						}),
				given("spring.datasource.url — 환경변수 꼴 SPRING_DATASOURCE_URL", "spring.datasource.url",
						inputs -> inputs.springEnvironmentVariables.put("SPRING_DATASOURCE_URL", url)),
				given("spring.datasource.hikari.jdbc-url", "spring.datasource.hikari.jdbc-url",
						inputs -> inputs.properties.put("spring.datasource.hikari.jdbc-url", url)),
				given("spring.datasource.hikari.jdbc-url — 환경변수 꼴 SPRING_DATASOURCE_HIKARI_JDBCURL",
						"spring.datasource.hikari.jdbc-url",
						inputs -> inputs.springEnvironmentVariables.put("SPRING_DATASOURCE_HIKARI_JDBCURL", url)),
				given("spring.flyway.url", "spring.flyway.url",
						inputs -> inputs.properties.put("spring.flyway.url", url)),
				given("spring.flyway.url — 환경변수 꼴 SPRING_FLYWAY_URL", "spring.flyway.url",
						inputs -> inputs.springEnvironmentVariables.put("SPRING_FLYWAY_URL", url)),
				given("드라이버 속성의 키", DRIVER_PROPERTIES,
						inputs -> inputs.properties.put(DRIVER_PROPERTIES + "." + CONNECTOR_J_PROPERTY, MARKER)),
				given("드라이버 속성의 키 — 환경변수 꼴, Boot 가 키를 작은 글자로 바꾼다", DRIVER_PROPERTIES,
						inputs -> inputs.springEnvironmentVariables.put(
								"SPRING_DATASOURCE_HIKARI_DATASOURCEPROPERTIES_PROFILESQL", MARKER)),
				given("드라이버 속성의 값 — jdbc:mysql://", DRIVER_PROPERTIES,
						inputs -> inputs.properties.put(DRIVER_PROPERTIES + ".url", url)),
				given("드라이버 속성의 값 — 큰 글자 JDBC:MYSQL://", DRIVER_PROPERTIES,
						inputs -> inputs.properties.put(DRIVER_PROPERTIES + ".url", "JDBC:MYSQL://" + query)),
				given("드라이버 속성의 값 — 퍼센트 인코딩 jdbc%3Amysql://", DRIVER_PROPERTIES,
						inputs -> inputs.properties.put(DRIVER_PROPERTIES + ".url", "jdbc%3Amysql://" + query)),
				given("드라이버 속성의 값 — 환경변수 꼴", DRIVER_PROPERTIES,
						inputs -> inputs.springEnvironmentVariables.put("SPRING_DATASOURCE_HIKARI_DATASOURCEPROPERTIES_URL",
								url)));
	}

	/**
	 * Boot 가 연결 URL 과 드라이버 속성을 받는 자리마다, 그리고 각 자리의 환경변수 꼴로 이름 하나를 준다. 드라이버 속성은 키와 값을 따로
	 * 준다 — 값은 접두사와 무관하게 URL 로도 읽는다.
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("Connector_J_의_자리")
	@DisplayName("운영 프로파일에서 Connector/J 의 진단 속성이 연결 URL·드라이버 속성의 자리마다 잡히고, 메시지가 그 자리를 말하며 URL 을 싣지 않는다")
	void Connector_J_의_자리마다_실패한다(String form, String place, Consumer<Inputs> given) {
		Inputs inputs = new Inputs();
		given.accept(inputs);

		assertThat(failure(inputs)).contains(CONNECTOR_J_PROPERTY, place).doesNotContain("localhost");
	}

	// --- URL 의 꼴 ---

	static Stream<Arguments> URL_의_꼴() {
		String value = "=" + MARKER;
		return Stream.of(
				Arguments.of("질의", URL + "?profileSQL" + value),
				Arguments.of("괄호 꼴의 호스트 자리", "jdbc:mysql://(host=localhost,port=3306,profileSQL" + value + ")/sp_auth"),
				Arguments.of("address= 꼴의 호스트 자리",
						"jdbc:mysql://address=(host=localhost)(port=3306)(profileSQL" + value + ")/sp_auth"),
				Arguments.of("여러 호스트",
						"jdbc:mysql://[localhost:3306,(host=localhost,port=3307,profileSQL" + value + ")]/sp_auth"),
				Arguments.of("퍼센트 인코딩한 키", URL + "?profile%53QL" + value),
				Arguments.of("앞뒤 공백", URL + "?characterEncoding=UTF-8& profileSQL " + value),
				Arguments.of("= 없는 키", URL + "?profileSQL&characterEncoding" + value),
				Arguments.of("대소문자를 바꾼 이름", URL + "?PROFILESQL" + value));
	}

	/** 연결 URL 의 꼴마다 이름 하나를 준다 — 자리는 {@code spring.datasource.url} 이다. */
	@ParameterizedTest(name = "{0}")
	@MethodSource("URL_의_꼴")
	@DisplayName("운영 프로파일에서 Connector/J 의 진단 속성이 URL 의 어느 꼴로 있어도 실패하고 메시지가 URL 을 싣지 않는다")
	void URL_의_꼴마다_실패한다(String form, String url) {
		Inputs inputs = new Inputs();
		inputs.properties.put("spring.datasource.url", url);

		assertThat(failure(inputs)).contains(CONNECTOR_J_PROPERTY, "spring.datasource.url").doesNotContain("localhost");
	}

	// --- JVM 의 로그 ---

	static Stream<Arguments> 값을_싣는_로그_선택() {
		return Stream.of(
				Arguments.of("-Xlog:exceptions=info", "exceptions"),
				Arguments.of("-Xlog:arguments", "arguments"),
				Arguments.of("-Xlog:all", "all"),
				Arguments.of("-Xlog", "all"),
				Arguments.of("-Xlog:", "all"),
				Arguments.of("-Xlog::stderr", "all"),
				Arguments.of("-Xlog:exceptions*", "exceptions*"),
				Arguments.of("-Xlog:arguments*", "arguments*"),
				Arguments.of("-Xlog:exceptions=debug", "exceptions"),
				Arguments.of("-Xlog:arguments=trace", "arguments"),
				Arguments.of("-Xlog:EXCEPTIONS", "exceptions"),
				Arguments.of("-Xlog:exceptions=INFO", "exceptions"),
				Arguments.of("-Xlog:gc,exceptions", "exceptions"),
				Arguments.of("-XX:+LogVMOutput", "LogVMOutput"),
				Arguments.of("-XX:+LogCompilation", "LogCompilation"),
				Arguments.of("+LogVMOutput", "LogVMOutput"));
	}

	/**
	 * 입력 인자의 목록을 판정에 값으로 건넨다 — 막는 꼴 하나와 값이 표지인 {@code -D} 하나다. {@code +LogVMOutput} 은 {@code -XX:Flags}
	 * 파일의 줄이 입력 인자에 드는 꼴이다.
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("값을_싣는_로그_선택")
	@DisplayName("운영 프로파일에서 입력 인자에 값을 싣는 로그 선택이 있으면 실패하고, 메시지가 태그 묶음·플래그의 이름을 말하며 입력 인자를 싣지 않는다")
	void 값을_싣는_로그_선택마다_실패한다(String option, String name) {
		Inputs inputs = new Inputs();
		inputs.inputArguments.addAll(List.of(SYSTEM_PROPERTY_ARGUMENT, option));

		assertThat(failure(inputs)).contains(name).doesNotContain(option);
	}

	@Test
	@DisplayName("운영 프로파일에서 값을 싣는 로그 선택 뒤에 -Xlog:disable 이 와도 실패한다 — 옵션의 순서를 보지 않는다")
	void 값을_싣는_선택_뒤에_disable_이_와도_실패한다() {
		Inputs inputs = new Inputs();
		inputs.inputArguments.addAll(List.of(SYSTEM_PROPERTY_ARGUMENT, "-Xlog:exceptions=info", "-Xlog:disable"));

		assertThat(failure(inputs)).contains("exceptions");
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {
			"-Xlog:gc*",
			"-Xlog:exceptions=warning",
			"-Xlog:all=warning",
			"-Xlog:disable",
			"-Xlog:async",
			"-Xlog:class*",
			"-verbose:gc",
			"-XX:+PrintVMOptions"})
	@DisplayName("운영 프로파일에서 값을 싣지 않는 로그 선택은 지나간다")
	void 값을_싣지_않는_로그_선택은_지나간다(String option) {
		Inputs inputs = new Inputs();
		inputs.inputArguments.addAll(List.of(SYSTEM_PROPERTY_ARGUMENT, option));

		passes(inputs);
	}

	@Test
	@DisplayName("운영 프로파일에서 JVM 의 로그 선택이 없는 입력 인자는 지나간다")
	void 로그_선택이_없는_입력_인자는_지나간다() {
		Inputs inputs = new Inputs();
		inputs.inputArguments.addAll(List.of("-Xmx512m", "-Dfile.encoding=UTF-8", "-XX:+UseG1GC"));

		passes(inputs);
	}

	// --- 운영 프로파일 ---

	static Stream<Arguments> 운영_프로파일을_켠_꼴() {
		return Stream.of(
				given("활성 프로파일", inputs -> { }),
				given("활성 프로파일 없이 기본 프로파일", inputs -> {
					inputs.activeProfiles = new String[0];
					inputs.defaultProfiles = new String[] {PROD};
				}),
				given("활성 프로파일 없이 기본 프로파일 — 환경변수 꼴 SPRING_PROFILES_DEFAULT", inputs -> {
					inputs.activeProfiles = new String[0];
					inputs.springEnvironmentVariables.put("SPRING_PROFILES_DEFAULT", PROD);
				}));
	}

	/** 활성 프로파일의 목록만 보는 가드는 기본 프로파일로 켠 운영을 놓친다 — 그 운영에서도 문턱은 걸린다. */
	@ParameterizedTest(name = "{0}")
	@MethodSource("운영_프로파일을_켠_꼴")
	@DisplayName("운영 프로파일을 활성 프로파일로 켜도, 활성 프로파일 없이 기본 프로파일로 켜도 실패한다")
	void 운영_프로파일을_켠_꼴마다_실패한다(String form, Consumer<Inputs> given) {
		Inputs inputs = new Inputs();
		given.accept(inputs);
		inputs.systemProperties.put(SYSTEM_PROPERTY, MARKER);

		assertThat(failure(inputs)).contains(SYSTEM_PROPERTY);
	}

	@Test
	@DisplayName("운영이 아닌 활성 프로파일이 있고 기본 프로파일만 운영이면 지나간다")
	void 다른_활성_프로파일이_있고_기본_프로파일만_운영이면_지나간다() {
		Inputs inputs = new Inputs();
		inputs.activeProfiles = new String[] {"local"};
		inputs.defaultProfiles = new String[] {PROD};
		inputs.systemProperties.put(SYSTEM_PROPERTY, MARKER);

		passes(inputs);
	}

	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {"local", "test"})
	@DisplayName("운영 프로파일이 아니면 가드 표의 키가 있어도 지나간다")
	void 운영_프로파일이_아니면_지나간다(String profile) {
		Inputs inputs = new Inputs();
		inputs.activeProfiles = new String[] {profile};
		inputs.systemProperties.put(SYSTEM_PROPERTY, MARKER);

		passes(inputs);
	}

	static Stream<Arguments> 앱_설정으로_켜는_출력() {
		return Stream.of(
				given("참이면 막는 키", inputs -> inputs.properties.put(SHOW_SQL, "true")),
				given("JPA 속성", inputs -> inputs.properties.put(JPA_PROPERTIES + ".hibernate.show_sql", "true")),
				given("JPA 속성과 같은 이름의 시스템 속성", inputs -> inputs.systemProperties.put("hibernate.show_sql", "true")),
				given("JPA 속성으로 준 연결 URL",
						inputs -> inputs.properties.put(JPA_PROPERTIES + ".hibernate.connection.url", URL)),
				given("예외 메시지에 질의를 붙이는 Connector/J 의 속성",
						inputs -> inputs.properties.put("spring.datasource.url", URL + "?dumpQueriesOnException=true")),
				given("배너로 찍을 파일", inputs -> inputs.properties.put(BANNER_LOCATION, "classpath:application.yml")),
				given("서블릿 컨텍스트의 초기화 파라미터",
						inputs -> inputs.properties.put(CONTEXT_PARAMETERS + "." + SHOW_SQL, "true")));
	}

	/** 로컬은 SQL 로그를 켜고 뜬다 — {@code application-local.yml.example} 이 {@code spring.jpa.show-sql} 을 참으로 적는다. */
	@ParameterizedTest(name = "{0}")
	@MethodSource("앱_설정으로_켜는_출력")
	@DisplayName("운영 프로파일이 아니면 앱 설정으로 켜는 출력의 키가 있어도 지나간다")
	void 운영_프로파일이_아니면_앱_설정으로_켜는_출력도_지나간다(String form, Consumer<Inputs> given) {
		Inputs inputs = new Inputs();
		given.accept(inputs);
		inputs.activeProfiles = new String[] {"local"};

		passes(inputs);
	}

	// --- 공통 ---

	static Stream<Arguments> 값이_빈_키() {
		return Stream.of(
				given("logging.config", "logging.config", inputs -> inputs.properties.put("logging.config", "")),
				given("시스템 속성", SYSTEM_PROPERTY, inputs -> inputs.systemProperties.put(SYSTEM_PROPERTY, "")),
				given("JVM 의 환경변수", "LOG4J_PROVIDER", inputs -> inputs.environmentVariables.put("LOG4J_PROVIDER", "")),
				given("연결 URL 의 질의", CONNECTOR_J_PROPERTY,
						inputs -> inputs.properties.put("spring.datasource.url", URL + "?" + CONNECTOR_J_PROPERTY + "=")),
				given("드라이버 속성", CONNECTOR_J_PROPERTY,
						inputs -> inputs.properties.put(DRIVER_PROPERTIES + "." + CONNECTOR_J_PROPERTY, "")),
				given("spring.banner.location", BANNER_LOCATION, inputs -> inputs.properties.put(BANNER_LOCATION, "")),
				given("JPA 속성", "hibernate.show_sql",
						inputs -> inputs.properties.put(JPA_PROPERTIES + ".hibernate.show_sql", "")),
				given("서블릿 컨텍스트의 초기화 파라미터", CONTEXT_PARAMETERS,
						inputs -> inputs.properties.put(CONTEXT_PARAMETERS + ".logging.guard.test", "")));
	}

	/**
	 * 판정은 키가 있는가다 — 값을 따지지 않는다. 읽는 길마다 빈 값을 하나씩 준다. 참이면 막는 키의 빈 값은 보지 않는다 — Boot 가 그 값을
	 * 읽다 스스로 기동에 실패한다.
	 */
	@ParameterizedTest(name = "{0}")
	@MethodSource("값이_빈_키")
	@DisplayName("운영 프로파일에서 값이 빈 키도 실패한다")
	void 값이_빈_키도_실패한다(String form, String name, Consumer<Inputs> given) {
		Inputs inputs = new Inputs();
		given.accept(inputs);

		assertThat(failure(inputs)).contains(name);
	}

	@Test
	@DisplayName("운영 프로파일에서 JPA 속성의 이름은 값이 false 여도 실패한다 — 참이면 막는 키와 달리 값을 보지 않는다")
	void JPA_속성은_값이_false_여도_실패한다() {
		Inputs inputs = new Inputs();
		inputs.properties.put(JPA_PROPERTIES + ".hibernate.show_sql", "false");

		assertThat(failure(inputs)).contains("hibernate.show_sql");
	}

	@Test
	@DisplayName("운영 프로파일에서 JPA 속성으로 준 연결 URL 을 실패 메시지에 싣지 않는다")
	void JPA_속성으로_준_연결_URL_을_메시지에_싣지_않는다() {
		Inputs inputs = new Inputs();
		inputs.properties.put(JPA_PROPERTIES + ".hibernate.connection.url", URL + "?password=" + MARKER);

		assertThat(failure(inputs)).contains("hibernate.connection.url").doesNotContain("localhost");
	}

	@Test
	@DisplayName("운영 프로파일에서 가드 표의 키도 값을 싣는 로그 선택도 없으면 지나간다")
	void 키가_없으면_지나간다() {
		passes(new Inputs());
	}

	/** 가드 표의 키와 이웃한 이름이다 — 켜는 키 없이는 하는 일이 없거나, 값도 SQL 도 싣지 않는다. */
	@ParameterizedTest(name = "{0}")
	@ValueSource(strings = {
			"spring.jpa.properties.hibernate.generate_statistics",
			"spring.jpa.properties.hibernate.format_sql",
			"server.tomcat.accesslog.directory",
			"spring.main.banner-mode"})
	@DisplayName("운영 프로파일에서 가드 표에 없는 앱 설정은 지나간다")
	void 가드_표에_없는_앱_설정은_지나간다(String key) {
		Inputs inputs = new Inputs();
		inputs.properties.put(key, MARKER);

		passes(inputs);
	}

	/** {@code SPRING_APPLICATION_JSON} 의 빈 객체가 이 꼴로 Environment 에 든다 — Boot 가 넣는 파라미터가 없다. */
	@Test
	@DisplayName("운영 프로파일에서 서블릿 컨텍스트의 초기화 파라미터가 빈 맵이면 지나간다")
	void 초기화_파라미터가_빈_맵이면_지나간다() {
		Inputs inputs = new Inputs();
		inputs.properties.put(CONTEXT_PARAMETERS, Map.of());

		passes(inputs);
	}

	@Test
	@DisplayName("운영 프로파일에서 이 서비스의 지금 연결 URL(application.yml 의 기본값)은 지나간다")
	void 이_서비스의_지금_연결_URL_은_지나간다() {
		Inputs inputs = new Inputs();
		inputs.applicationYml = true;

		assertThat(Binder.get(inputs.environment()).bind("spring.datasource.url", String.class).get())
				.as("대조 — DB_URL 이 없어 application.yml 의 기본 URL 이 그 자리에 풀리고, 그 URL 에 질의가 있다")
				.startsWith("jdbc:mysql://")
				.contains("?");
		passes(inputs);
	}

	@Test
	@DisplayName("운영 프로파일에서 이 서비스의 지금 운영 설정(application.yml·application-prod.yml)은 지나간다")
	void 이_서비스의_지금_운영_설정은_지나간다() {
		Inputs inputs = new Inputs();
		inputs.applicationYml = true;
		inputs.applicationProdYml = true;

		assertThat(Binder.get(inputs.environment()).bind(SHOW_SQL, Boolean.class).get())
				.as("대조 — 운영 설정이 참이면 막는 키를 거짓으로 적는다. 있는지만 보는 판정은 이 설정을 막는다")
				.isFalse();
		passes(inputs);
	}

	@Test
	@DisplayName("운영 프로파일에서 지금 운영 설정에 환경변수 SPRING_JPA_SHOW_SQL=true 를 더하면 실패한다")
	void 지금_운영_설정에_SQL_로그를_켜는_환경변수를_더하면_실패한다() {
		Inputs inputs = new Inputs();
		inputs.applicationYml = true;
		inputs.applicationProdYml = true;
		inputs.springEnvironmentVariables.put("SPRING_JPA_SHOW_SQL", "true");

		assertThat(failure(inputs)).contains(SHOW_SQL);
	}

	// --- 도우미 ---

	/**
	 * 판정에 건네는 것 — 모두 지어낸 것이다. 운영 프로파일을 활성 프로파일로 켠 것 말고는 비었다. 줄마다 한 차원만 채운다.
	 */
	static final class Inputs {

		/** Environment 의 맨 앞 출처 — 설정 파일·기동 인자의 자리다. */
		final Map<String, Object> properties = new LinkedHashMap<>();

		/** Environment 의 시스템 속성 출처({@code -D} 꼴). 테스트 JVM 의 것 대신 넣는다. */
		final Map<String, Object> springSystemProperties = new LinkedHashMap<>();

		/** Environment 의 환경변수 출처. Boot 는 그 이름의 출처에만 환경변수의 이름 규칙을 쓴다. 테스트 JVM 의 것 대신 넣는다. */
		final Map<String, Object> springEnvironmentVariables = new LinkedHashMap<>();

		/** 판정에 건네는 JVM 의 시스템 속성. */
		final Map<String, String> systemProperties = new LinkedHashMap<>();

		/** 판정에 건네는 JVM 의 환경변수. */
		final Map<String, String> environmentVariables = new LinkedHashMap<>();

		/** 판정에 건네는 JVM 의 입력 인자. */
		final List<String> inputArguments = new ArrayList<>();

		String[] activeProfiles = {PROD};

		/** 비면 Spring 의 기본 — {@code spring.profiles.default} 의 값, 없으면 {@code default} — 이다. */
		String[] defaultProfiles = {};

		/** 이 서비스의 {@code application.yml} 을 함께 넣는다 — Boot 처럼 환경변수 출처의 뒤다. */
		boolean applicationYml;

		/** 이 서비스의 {@code application-prod.yml} 을 함께 넣는다 — Boot 처럼 {@code application.yml} 의 앞이다. */
		boolean applicationProdYml;

		StandardEnvironment environment() {
			StandardEnvironment environment = new StandardEnvironment();
			MutablePropertySources sources = environment.getPropertySources();
			sources.replace(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME, new MapPropertySource(
					StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME, this.springSystemProperties));
			sources.replace(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, new SystemEnvironmentPropertySource(
					StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, this.springEnvironmentVariables));
			sources.addFirst(new MapPropertySource("logging-guard-test", this.properties));
			if (this.applicationProdYml) {
				addYaml(sources, "application-prod.yml");
			}
			if (this.applicationYml) {
				addYaml(sources, "application.yml");
			}
			environment.setActiveProfiles(this.activeProfiles);
			if (this.defaultProfiles.length > 0) {
				environment.setDefaultProfiles(this.defaultProfiles);
			}
			return environment;
		}

		private static void addYaml(MutablePropertySources sources, String file) {
			try {
				new YamlPropertySourceLoader().load(file, new ClassPathResource(file)).forEach(sources::addLast);
			} catch (IOException e) {
				throw new UncheckedIOException(e);
			}
		}

		void check() {
			LoggingStartupGuard.check(environment(), this.systemProperties, this.environmentVariables,
					this.inputArguments);
		}

	}

	private static Arguments given(String description, Consumer<Inputs> given) {
		return Arguments.of(description, given);
	}

	private static Arguments given(String description, String name, Consumer<Inputs> given) {
		return Arguments.of(description, name, given);
	}

	/** 가드가 {@link IllegalStateException} 으로 실패했음을 보고 그 메시지를 돌려준다. 메시지에 값의 표지가 없다. */
	private static String failure(Inputs inputs) {
		Throwable failure = catchThrowable(inputs::check);
		assertThat(failure).as("가드의 실패다").isInstanceOf(IllegalStateException.class);
		assertThat(failure.getMessage()).as("가드는 이름만 싣는다 — 값의 표지가 없다").doesNotContain(MARKER);
		return failure.getMessage();
	}

	private static void passes(Inputs inputs) {
		assertThatCode(inputs::check).doesNotThrowAnyException();
	}

}
