package com.example.auth.global.config;

import java.lang.management.ManagementFactory;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.Profiles;

// 정본: sp-docs/conventions.md §8.2
// 세 서비스가 같은 코드를 갖는 복제 대상이다 (sp-docs/conventions.md §7.1).
// 변경 시 세 서비스를 함께 고친다.

/**
 * 운영 프로파일의 INFO 문턱({@link InfoThresholdLogFilter})이 막지 못하는 로그 출력을 켜는 설정이 있으면 기동을 실패시킨다 —
 * sp-docs/conventions.md §8.2 의 가드 표의 키와, JVM 의 로그 가운데 값을 싣는 선택이다. 이름의 목록과 근거는
 * sp-docs/plan/phase2-auth-member.md 의 AU-26·AU-28 이 갖는다. 키는 값을 따지지 않고 있으면 실패한다 — 빈 값도 그렇다. Boot 의 참·거짓
 * 키({@link #BOOLEAN_KEYS})는 값을 보아 참이면 실패한다.
 *
 * <p><b>운영 프로파일은 {@code acceptsProfiles} 로 가른다.</b> 활성 프로파일에 들거나, 활성 프로파일이 없을 때 기본 프로파일에 들면
 * 운영이다 — 문턱을 거는 운영 블록({@code <springProfile>})과 같은 판정이다. 활성 프로파일의 목록만 보면 기본 프로파일로 켠 운영에서
 * 문턱은 걸리고 가드는 돌지 않는다.
 *
 * <p><b>키를 읽는 쪽이 보는 출처와 이름 꼴로 본다.</b>
 * <ul>
 *   <li>Boot 가 읽는 키는 Boot 처럼 Environment 로 본다 — 환경변수·{@code -D}·{@code SPRING_APPLICATION_JSON}·기동 인자·설정 파일이 모두
 *       거기 든다</li>
 *   <li>Hibernate 의 이름은 Boot 가 넘기는 JPA 속성의 맵({@code spring.jpa.properties})의 키로 본다 — 이름 하나로 찾으면 대괄호 꼴
 *       ({@code spring.jpa.properties[hibernate.show_sql]})을 놓친다. 그 가운데 Hibernate 가 JVM 의 시스템 속성으로도 받는 이름은 시스템
 *       속성으로도 본다</li>
 *   <li>시스템 속성으로 읽는 키는 JVM 의 시스템 속성으로 본다</li>
 *   <li>log4j-api 의 키는 JVM 의 시스템 속성과 환경변수로, 출처마다 log4j-api 의 정규형과 이름 그대로를 본다. 환경변수는 Spring 의
 *       Environment 로 보지 않는다 — Spring 은 {@code spring.getenv.ignore} 가 켜지면 환경변수를 읽지 않지만 log4j-api 는 JVM 의 것을
 *       직접 읽는다. 환경변수의 이름은 대소문자를 가리지 않고 견준다 — log4j-api 가 이름 그대로를 찾는 {@code System.getenv(String)} 은
 *       Windows 에서 대소문자를 가리지 않는다</li>
 *   <li>Connector/J 의 진단 속성은 Boot 가 연결 URL 과 드라이버 속성을 받는 자리마다 {@link Binder} 로 본다 — 자리표시자가 풀리고,
 *       느슨한 바인딩의 꼴(환경변수 꼴 등)이 그 자리가 된다</li>
 *   <li>JVM 의 로그 선택은 JVM 의 입력 인자로 본다 — 명령행과, JVM·런처가 읽는 환경변수·인자 파일의 옵션이 그 목록에 든다</li>
 * </ul>
 *
 * <p><b>환경 후처리기로 둔 이유는 순서다.</b> 순서를 주지 않은 후처리기는 설정 파일·프로파일·{@code SPRING_APPLICATION_JSON} 을 읽는
 * 후처리기 뒤에 돌고, Boot 는 후처리기를 부르는 리스너를 로깅 리스너보다 먼저 부른다 — 가드는 {@code logging.config} 의 출처를 모두 본
 * 뒤, Boot 가 그 키로 로깅 설정을 읽기 전에 기동을 멈춘다. 등록은 {@code META-INF/spring.factories} 다. 문턱과 한 클래스로 묶지
 * 않는다 — {@code logging.config} 가 설정 파일을 바꾸면 문턱은 생기지도 않는다.
 *
 * <p><b>실패 메시지는 이름만 싣는다</b> — 키의 이름, JPA 속성이나 Connector/J 의 속성이면 그 이름과 찾은 자리의 이름, JVM 의 로그면 태그
 * 묶음이나 플래그의 이름이다. 값·URL·입력 인자는 싣지 않는다 — URL 에 비밀번호를 단 배포가 있을 수 있고, 입력 인자의 목록에는 {@code -D}
 * 의 값이 있다.
 *
 * <p>판정({@link #check})은 JVM 의 시스템 속성·환경변수·입력 인자를 값으로 받는다 — 기동 때는 JVM 의 것을 넘기고, 단위 테스트는 JVM 의
 * 상태를 바꾸지 않고 지어 넣는다.
 */
public class LoggingStartupGuard implements EnvironmentPostProcessor {

	/** 운영 프로파일의 이름. 서비스의 상수를 부르지 않는다 — 이 클래스는 복제본이다 (sp-docs/conventions.md §7.1). */
	private static final String PROD_PROFILE = "prod";

	/** Boot 가 Environment 로 읽는 키 — 있으면 실패한다. */
	private static final List<String> SETTING_KEYS = List.of(
			// 다른 logback 설정을 읽게 해 문턱을 없앤다
			"logging.config",
			// 그 자리의 파일을 배너로 표준 출력에 쓰고 자리표시자를 푼다 — 설정 파일을 고르면 그 파일이 받는 비밀이 나온다
			"spring.banner.location");

	/**
	 * Boot 의 참·거짓 키 — 참이면 실패한다. 거짓은 그 출력을 끄는 값이고, 운영 설정 파일이 {@code spring.jpa.show-sql} 을 거짓으로 적는다 —
	 * 있는지만 보면 운영이 뜨지 않는다. 참의 꼴은 옮겨 적지 않고 Boot 가 그 키를 읽는 {@link Binder} 에 맡긴다.
	 */
	private static final List<String> BOOLEAN_KEYS = List.of(
			// Tomcat 이 접속 주소와 쿼리가 든 요청 줄을 logback 밖의 파일에 쓴다
			"server.tomcat.accesslog.enabled",
			// Spring MVC 가 처리한 예외의 메시지를 WARN 으로 남긴다 — 본문 검증의 예외면 거절된 값이 실린다
			"spring.mvc.log-resolved-exception",
			// Hibernate 가 SQL 을 표준 출력에 쓴다
			"spring.jpa.show-sql");

	/** Boot 가 Hibernate 에 넘기는 JPA 속성의 자리. */
	private static final String JPA_PROPERTIES_PLACE = "spring.jpa.properties";

	/** 그 자리에서 보는 Hibernate 의 이름 — 있으면 실패한다. Hibernate 가 읽는 이름 그대로 견준다. */
	private static final List<String> JPA_PROPERTY_KEYS = List.of(
			// SQL 을 표준 출력에, 느린 SQL 을 INFO 로 쓴다
			"hibernate.show_sql",
			"hibernate.log_slow_query",
			"hibernate.session.events.log.LOG_QUERIES_SLOWER_THAN_MS",
			// Hibernate 의 설정 파일 — 위의 이름이 가드가 열지 않는 파일로 들어온다
			"hibernate.cfg_xml_file",
			// Boot 의 DataSource 대신 여는 연결의 URL — Connector/J 의 속성이 가드가 URL 을 읽는 자리 밖으로 들어온다
			"hibernate.connection.url",
			"jakarta.persistence.jdbc.url",
			"javax.persistence.jdbc.url");

	/**
	 * 서블릿 컨텍스트의 초기화 파라미터의 자리 — 안의 이름과 무관하게 하나라도 있으면 실패한다. Boot 는 웹 서버를 만든 뒤 그 이름과 값을
	 * Environment 에 {@code -D}·환경변수·설정 파일보다 앞선 출처로 들인다 — 그 전에 도는 가드는 그 값을 보지 못한다.
	 */
	private static final String CONTEXT_PARAMETERS_PLACE = "server.servlet.context-parameters";

	/** JVM 의 시스템 속성으로 보는 키 — 읽는 쪽이 시스템 속성으로 읽는다. */
	private static final List<String> SYSTEM_PROPERTY_KEYS = List.of(
			// Boot 의 로깅 시스템을 바꾸거나 끈다
			"org.springframework.boot.logging.LoggingSystem",
			// JUL 의 설정·관리자를 바꾼다 — JUL 의 줄이 logback 으로 가는 브리지를 비켜 갈 수 있다
			"java.util.logging.config.file",
			"java.util.logging.config.class",
			"java.util.logging.manager",
			// log4j-api 의 공급자를 고른다 — 정규형과 이름 그대로
			"log4j2.provider",
			"log4j.provider",
			"log4j2.loggerContextFactory",
			// JDK HttpClient 의 로그
			"jdk.httpclient.HttpClient.log",
			"jdk.internal.httpclient.debug",
			// Hikari 가 연결 URL 과 드라이버 속성을 받는 설정 파일 — 가드는 그 파일을 열지 않는다
			"hikaricp.configurationFile",
			// Hibernate 가 JPA 속성의 바탕으로 읽는 이름 — 연결 URL 의 이름은 시스템 속성으로는 연결을 바꾸지 않아 넣지 않는다
			"hibernate.show_sql",
			"hibernate.log_slow_query",
			"hibernate.session.events.log.LOG_QUERIES_SLOWER_THAN_MS",
			"hibernate.cfg_xml_file",
			// JDK 가 디버그·추적 출력을 표준 출력·표준 오류에, 또는 자기가 붙인 콘솔 핸들러로 바로 쓰게 하는 속성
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
			"sun.net.httpserver.debug");

	/** log4j-api 가 JVM 의 환경변수에서 찾는 이름 — 정규형과 이름 그대로. 대소문자를 가리지 않고 견준다. */
	private static final List<String> ENVIRONMENT_VARIABLE_KEYS = List.of(
			"LOG4J_PROVIDER",
			"LOG4J_LOGGER_CONTEXT_FACTORY",
			"log4j.provider",
			"log4j2.loggerContextFactory");

	/**
	 * Connector/J 의 진단 속성 — Connector/J 가 「Debugging/Profiling」 으로 묶은 속성, 그 속성을 켜는 설정 묶음을 고르는
	 * {@code useConfigs}, 질의마다 부를 클래스를 고르는 {@code queryInterceptors}, 예외 메시지에 질의·서버 상태·스레드 덤프를 붙이는 속성이다.
	 * 대소문자를 가리지 않고 견준다.
	 */
	private static final List<String> CONNECTOR_J_PROPERTIES = List.of(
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
			"includeThreadDumpInDeadlockExceptions");

	/** Boot 가 연결 URL 을 받는 자리 — 데이터소스, 그것을 덮는 Hikari 의 자리, Flyway 가 따로 여는 연결. */
	private static final List<String> URL_PLACES = List.of(
			"spring.datasource.url",
			"spring.datasource.hikari.jdbc-url",
			"spring.flyway.url");

	/** Hikari 가 드라이버에 그대로 넘기는 드라이버 속성의 자리. 키는 속성의 이름이고, 값은 모두 URL 로도 읽는다. */
	private static final String DRIVER_PROPERTIES_PLACE = "spring.datasource.hikari.data-source-properties";

	/** URL 에서 속성의 키 앞에 오는 글자 — 질의의 {@code ?}·{@code &}, 호스트 자리의 괄호·쉼표·대괄호. */
	private static final Pattern URL_SEPARATORS = Pattern.compile("[?&,()\\[\\]]");

	/** 값을 싣는 태그 묶음을 켜는 {@code -Xlog} 의 태그 — 모든 태그, 그 묶음의 이름, 그 묶음의 와일드카드. 소문자로 견준다. */
	private static final Set<String> VALUE_TAGS = Set.of("all", "exceptions", "arguments", "exceptions*", "arguments*");

	/** 켜면 그 묶음의 info 줄이 함께 나가는 수준. 수준을 주지 않은 선택은 info 다. */
	private static final Set<String> VALUE_LEVELS = Set.of("info", "debug", "trace");

	/** {@code -Xlog:} 의 꼬리 가운데 선택이 아닌 것 — 로그를 끄고, 비동기로 쓰고, 도움말을 찍는다. */
	private static final Set<String> XLOG_COMMANDS = Set.of("disable", "async", "help");

	/** JVM 인자와 시스템 속성을 파일에 쓰는 진단 플래그. */
	private static final List<String> VALUE_FLAGS = List.of("LogVMOutput", "LogCompilation");

	@Override
	public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
		check(environment, systemProperties(), System.getenv(),
				ManagementFactory.getRuntimeMXBean().getInputArguments());
	}

	/**
	 * 운영 프로파일이면 가드 표의 키와 값을 싣는 로그 선택을 판정하고, 하나라도 걸리면 실패한다. 걸린 것을 모두 메시지에 싣는다 — 이름만이다.
	 *
	 * @param environment 기동의 Environment — 앱 설정의 키와 Connector/J 의 자리를 여기서 읽는다
	 * @param systemProperties JVM 의 시스템 속성
	 * @param environmentVariables JVM 의 환경변수
	 * @param inputArguments JVM 의 입력 인자
	 */
	static void check(ConfigurableEnvironment environment, Map<String, String> systemProperties,
			Map<String, String> environmentVariables, List<String> inputArguments) {
		if (!environment.acceptsProfiles(Profiles.of(PROD_PROFILE))) {
			return;
		}
		Binder binder = Binder.get(environment);
		Set<String> found = new LinkedHashSet<>();

		findSettings(binder, found);
		for (String key : SYSTEM_PROPERTY_KEYS) {
			if (systemProperties.containsKey(key)) {
				found.add("시스템 속성 " + key);
			}
		}
		for (String key : ENVIRONMENT_VARIABLE_KEYS) {
			for (String variable : environmentVariables.keySet()) {
				if (variable.equalsIgnoreCase(key)) {
					found.add("환경변수 " + variable);
				}
			}
		}
		findConnectorJProperties(binder, found);
		findLogSelections(inputArguments, found);

		if (!found.isEmpty()) {
			throw new IllegalStateException("운영 프로파일에서 INFO 문턱이 막지 못하는 로그 출력을 켜는 설정이 있다 — "
					+ String.join(", ", found) + ". 그 설정을 지우고 다시 띄운다 (sp-docs/conventions.md §8.2).");
		}
	}

	/** Boot 가 읽는 앱 설정의 키를 찾는다. Boot 처럼 바인드하므로 이름의 꼴과 참·거짓의 꼴이 Boot 와 같이 갈린다. */
	private static void findSettings(Binder binder, Set<String> found) {
		for (String key : SETTING_KEYS) {
			if (binder.bind(key, String.class).isBound()) {
				found.add("설정 키 " + key);
			}
		}
		for (String key : BOOLEAN_KEYS) {
			if (binder.bind(key, Boolean.class).orElse(false)) {
				found.add("설정 키 " + key);
			}
		}
		Map<String, String> jpaProperties = binder
				.bind(JPA_PROPERTIES_PLACE, Bindable.mapOf(String.class, String.class))
				.orElse(Map.of());
		for (String key : JPA_PROPERTY_KEYS) {
			if (jpaProperties.containsKey(key)) {
				found.add("설정 키 " + JPA_PROPERTIES_PLACE + "." + key);
			}
		}
		Map<String, String> contextParameters = binder
				.bind(CONTEXT_PARAMETERS_PLACE, Bindable.mapOf(String.class, String.class))
				.orElse(Map.of());
		if (!contextParameters.isEmpty()) {
			found.add("설정 키 " + CONTEXT_PARAMETERS_PLACE);
		}
	}

	/**
	 * Connector/J 의 진단 속성을 Boot 가 연결 URL 과 드라이버 속성을 받는 자리마다 찾는다. 드라이버 속성은 키를 이름으로 견주고, 값은
	 * 접두사와 무관하게 URL 로도 읽는다 — Hikari 는 드라이버 속성을 데이터소스 클래스의 설정자로도 넣고, Connector/J 의 데이터소스는 URL 의
	 * 설정자를 갖는다. Connector/J 는 URL 의 접두사도 퍼센트 인코딩을 풀고 대소문자 없이 맞춘다.
	 */
	private static void findConnectorJProperties(Binder binder, Set<String> found) {
		for (String place : URL_PLACES) {
			binder.bind(place, String.class).ifBound(url -> findInUrl(url, place, found));
		}
		Map<String, String> driverProperties = binder
				.bind(DRIVER_PROPERTIES_PLACE, Bindable.mapOf(String.class, String.class))
				.orElse(Map.of());
		driverProperties.forEach((key, value) -> {
			findProperty(key, DRIVER_PROPERTIES_PLACE + " 의 키", found);
			findInUrl(value, DRIVER_PROPERTIES_PLACE + " 의 값", found);
		});
	}

	/**
	 * URL 에서 Connector/J 의 진단 속성을 찾는다. Connector/J 는 질의({@code ?} 뒤, {@code &} 로 가른 {@code 키=값})와 호스트 자리의
	 * 속성 — 괄호 꼴 {@code (host=…,키=값)}, {@code address=(host=…)(키=값)}, 쉼표나 {@code […]} 로 묶은 여러 호스트 — 을 읽는다. 여기서는
	 * 그 가르는 글자 뒤에 오는 키를 모두 견주어 Connector/J 보다 넓게 본다. 첫 조각은 접두사와 호스트·경로의 앞이라 속성이 아니다. 키는
	 * {@code =} 앞까지이고 {@code =} 가 없어도 키다.
	 */
	private static void findInUrl(String url, String place, Set<String> found) {
		String[] segments = URL_SEPARATORS.split(url);
		for (int i = 1; i < segments.length; i++) {
			int equals = segments[i].indexOf('=');
			findProperty(equals < 0 ? segments[i] : segments[i].substring(0, equals), place, found);
		}
	}

	/**
	 * 키를 Connector/J 의 진단 속성과 견준다. 퍼센트 인코딩을 풀고 앞뒤 공백을 지운 뒤 대소문자 없이 견준다 — Connector/J 는 이 이름들을
	 * 대소문자 그대로만 읽지만, 환경변수로 준 드라이버 속성의 키는 Boot 가 작은 글자로 바꾼다. 메시지에는 키가 아니라 목록의 이름을 싣는다.
	 */
	private static void findProperty(String key, String place, Set<String> found) {
		String name = decode(key).trim();
		for (String property : CONNECTOR_J_PROPERTIES) {
			if (property.equalsIgnoreCase(name)) {
				found.add("Connector/J 의 속성 " + property + "(" + place + ")");
			}
		}
	}

	/** 퍼센트 인코딩을 푼다. 풀 수 없는 꼴은 그대로 견준다 — Connector/J 는 URL 에서 그런 키를 풀다 실패해 그 URL 로 연결하지 못한다. */
	private static String decode(String text) {
		try {
			return URLDecoder.decode(text, StandardCharsets.UTF_8);
		} catch (IllegalArgumentException e) {
			return text;
		}
	}

	/**
	 * JVM 의 입력 인자에서 값을 싣는 로그 선택과 진단 플래그를 찾는다. 플래그는 명령행의 꼴({@code -XX:+LogVMOutput})과 {@code -XX:Flags}
	 * 파일의 줄의 꼴({@code +LogVMOutput})이다 — JVM 이 그 파일의 줄을 그대로 입력 인자에 넣는다. 옵션의 순서를 보지 않는다 — 뒤의
	 * 옵션이 그 선택을 꺼도 막는다.
	 */
	private static void findLogSelections(List<String> inputArguments, Set<String> found) {
		for (String argument : inputArguments) {
			for (String flag : VALUE_FLAGS) {
				if (argument.equals("-XX:+" + flag) || argument.equals("+" + flag)) {
					found.add("JVM 의 플래그 " + flag);
				}
			}
			if (argument.equals("-Xlog")) {
				// 선택 칸이 없으면 all=info 다
				found.add("JVM 의 로그 선택 all");
			} else if (argument.startsWith("-Xlog:")) {
				findInXlog(argument.substring("-Xlog:".length()), found);
			}
		}
	}

	/**
	 * {@code -Xlog:} 의 꼬리({@code <선택>[:<출력>[:<꾸밈>[:<출력 옵션>]]]})에서 첫 칸을 쉼표로 가른 선택 하나하나를 본다. 첫 칸이 비면
	 * ({@code -Xlog:}, {@code -Xlog::stderr}) all=info 다. 태그와 수준은 대소문자를 가리지 않고 견준다 — JVM 이 태그와 수준을 그렇게
	 * 받는다. 출력처·꾸밈·출력 옵션은 보지 않는다.
	 */
	private static void findInXlog(String tail, Set<String> found) {
		if (XLOG_COMMANDS.contains(tail)) {
			return;
		}
		int colon = tail.indexOf(':');
		String selections = colon < 0 ? tail : tail.substring(0, colon);
		if (selections.isEmpty()) {
			found.add("JVM 의 로그 선택 all");
			return;
		}
		for (String selection : selections.split(",")) {
			int equals = selection.indexOf('=');
			String tags = (equals < 0 ? selection : selection.substring(0, equals)).toLowerCase(Locale.ROOT);
			String level = equals < 0 ? "info" : selection.substring(equals + 1).toLowerCase(Locale.ROOT);
			if (VALUE_TAGS.contains(tags) && VALUE_LEVELS.contains(level)) {
				found.add("JVM 의 로그 선택 " + tags);
			}
		}
	}

	/** JVM 의 시스템 속성 — 문자열인 키와 값이다. */
	private static Map<String, String> systemProperties() {
		Properties properties = System.getProperties();
		Map<String, String> copy = new HashMap<>();
		for (String name : properties.stringPropertyNames()) {
			copy.put(name, properties.getProperty(name));
		}
		return copy;
	}

}
