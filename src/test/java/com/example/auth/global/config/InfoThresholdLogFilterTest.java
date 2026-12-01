package com.example.auth.global.config;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.core.spi.FilterReply;
import java.lang.reflect.Method;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * 운영 프로파일의 INFO 문턱({@link InfoThresholdLogFilter})의 판정을 수준마다 고정한다 (sp-docs/conventions.md §8.2 의 「테스트의
 * 요건」). 문턱이 운영 블록에 걸려 있는지는 서비스의 {@code LogbackSpringConfigTest} 가 설정 파일의 내용으로 본다. 운영 프로파일의 실제
 * 출력은 테스트의 컨텍스트로 재지 않는다 — 한 JVM 의 테스트 컨텍스트는 어느 것이 먼저 로깅을 초기화했느냐에 따라 운영 블록을 읽지
 * 않는다.
 *
 * <p>수준은 logback 의 {@link Level} 상수로 준다 — 문턱의 상수를 가져다 쓰면 그 상수를 바꾼 변이에서 기대가 함께 움직이고, 수준
 * 이름의 문자열은 틀리면 logback 이 조용히 DEBUG 로 읽는다. 문면은 지어낸 것이다.
 */
class InfoThresholdLogFilterTest {

	private static final String MESSAGE = "made-up message {}";

	private final LoggerContext context = new LoggerContext();

	private final InfoThresholdLogFilter filter = new InfoThresholdLogFilter();

	static Stream<Level> INFO_미만() {
		return Stream.of(Level.TRACE, Level.DEBUG);
	}

	static Stream<Level> INFO_이상() {
		return Stream.of(Level.INFO, Level.WARN, Level.ERROR);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("INFO_미만")
	@DisplayName("INFO 미만은 버린다(DENY) — 문면이 null 인 수준 검사도 같다")
	void INFO_미만은_버린다(Level level) {
		assertThat(decide(level, MESSAGE)).isEqualTo(FilterReply.DENY);
		assertThat(decide(level, null))
				.as("수준 검사(isDebugEnabled 등)는 문면 없이 부른다 — DENY 여야 이벤트가 만들어지지 않는다")
				.isEqualTo(FilterReply.DENY);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("INFO_이상")
	@DisplayName("INFO 이상은 판정하지 않는다(NEUTRAL, ACCEPT 가 아니다) — 문면이 null 인 수준 검사도 같다")
	void INFO_이상은_판정하지_않는다(Level level) {
		assertThat(decide(level, MESSAGE)).isEqualTo(FilterReply.NEUTRAL);
		assertThat(decide(level, null)).as("수준 검사").isEqualTo(FilterReply.NEUTRAL);
	}

	/**
	 * 위 두 판정이 로거에서 무엇이 되는지 본다 (sp-docs/conventions.md §8.2 의 규칙 표). 문턱을 건 컨텍스트에서는 TRACE 로 둔 로거도
	 * DEBUG·TRACE 가 꺼진다 — 수준을 올려도 그 줄은 나가지 않는다. INFO 이상은 로거의 수준대로다 — WARN 으로 둔 로거의 INFO 가 꺼져
	 * 있으면 문턱이 로거 수준의 판정을 건너뛰게 하지 않은 것이다.
	 */
	@Test
	@DisplayName("문턱을 건 로거 컨텍스트에서는 TRACE 로 둔 로거도 DEBUG·TRACE 가 꺼지고, INFO 이상은 로거의 수준을 따른다")
	void 문턱을_건_컨텍스트에서는_로거의_수준을_올려도_DEBUG_가_꺼진다() {
		this.filter.start();
		this.context.addTurboFilter(this.filter);
		Logger trace = this.context.getLogger("threshold.trace");
		trace.setLevel(Level.TRACE);
		Logger warn = this.context.getLogger("threshold.warn");
		warn.setLevel(Level.WARN);

		assertThat(trace.isTraceEnabled()).as("TRACE 로 둔 로거의 TRACE").isFalse();
		assertThat(trace.isDebugEnabled()).as("TRACE 로 둔 로거의 DEBUG").isFalse();
		assertThat(trace.isInfoEnabled()).as("TRACE 로 둔 로거의 INFO").isTrue();
		assertThat(warn.isInfoEnabled()).as("WARN 으로 둔 로거의 INFO — NEUTRAL 이라 로거의 수준이 끈다").isFalse();
		assertThat(warn.isWarnEnabled()).as("WARN 으로 둔 로거의 WARN").isTrue();
	}

	/**
	 * logback 은 설정 파일의 자식 요소(예: {@code <level>DEBUG</level>})를 그 이름의 설정자({@code set…}·{@code add…})로 넣는다. 이
	 * 클래스가 그런 메서드를 두지 않으면 문턱을 설정으로 바꿀 자리가 없다 (sp-docs/conventions.md §8.2 — 문턱의 수준은 코드의 상수다).
	 */
	@Test
	@DisplayName("문턱의 수준을 받는 설정자가 없다")
	void 문턱의_수준을_받는_설정자가_없다() {
		assertThat(InfoThresholdLogFilter.class.getDeclaredMethods())
				.extracting(Method::getName)
				.noneMatch(name -> name.startsWith("set") || name.startsWith("add"));
	}

	private FilterReply decide(Level level, String format) {
		return this.filter.decide(null, this.context.getLogger("threshold.decide"), level, format, null, null);
	}

}
