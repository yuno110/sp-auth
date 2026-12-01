package com.example.auth.global.config;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.turbo.TurboFilter;
import ch.qos.logback.core.spi.FilterReply;
import org.slf4j.Marker;

// 정본: sp-docs/conventions.md §8.2
// 세 서비스가 같은 코드를 갖는 복제 대상이다 (sp-docs/conventions.md §7.1).
// 변경 시 세 서비스를 함께 고친다.

/**
 * 운영 프로파일의 INFO 문턱이다. 이벤트의 수준이 INFO 미만이면 {@link FilterReply#DENY}, 그 밖은 {@link FilterReply#NEUTRAL} 로
 * 답한다. 서비스의 {@code logback-spring.xml} 의 운영 블록({@code <springProfile name="prod">})이 로거 컨텍스트에 건다 — 로컬·테스트
 * 프로파일에는 문턱이 없다 (sp-docs/tech-stack.md §4.8).
 *
 * <p><b>로거의 수준보다 먼저 판정한다.</b> logback 은 TurboFilter 를 로거의 수준보다 먼저 본다 — {@code DENY} 면
 * {@code isDebugEnabled()} 같은 수준 검사가 거짓이 되고 이벤트가 만들어지지 않는다. 수준 검사는 문면 없이({@code format} 이
 * {@code null}) 이 판정을 부르므로 문면을 보지 않는다. 그래서 수준을 어디서 올리든 — {@code LOGGING_LEVEL_*}, {@code --debug},
 * actuator 의 loggers — 그 줄은 나가지 않고, 콘솔 문턱의 속성·환경변수는 이 뒤의 appender 필터라 닿지 않는다. JUL 의 줄은 Boot 가
 * 건 JUL→SLF4J 브리지에서 이 판정을 지난다. SLF4J 의 이벤트를 받는 판정은 TurboFilter 의 기본 구현이 이 판정에 넘긴다.
 *
 * <p><b>{@code ACCEPT} 를 돌려주지 않는다.</b> {@code ACCEPT} 는 로거 수준의 판정을 건너뛰게 한다. {@code NEUTRAL} 이면 INFO 이상의
 * 줄은 로거의 수준대로 나가고, UNIQUE 충돌의 필터(sp-docs/conventions.md §8.1)와 놓는 순서가 판정을 바꾸지 않는다.
 *
 * <p><b>문턱은 상수다.</b> 설정자를 두지 않는다 — logback 은 설정 파일의 자식 요소를 설정자로 넣으므로, 설정자가 없으면 설정 파일·
 * 설정값·환경변수로 문턱을 바꿀 자리가 없다. 이 필터를 비켜 가는 설정 가운데 가드 표에 든 것(예: 다른 logback 설정을 읽게 하는
 * {@code logging.config})은 이 클래스가 아니라 기동 가드({@link LoggingStartupGuard})가 막는다 — 그 설정이면 이 필터는 생기지도
 * 않는다. 가드가 이름으로 모르는 길은 남는다 (sp-docs/conventions.md §8.2).
 */
public class InfoThresholdLogFilter extends TurboFilter {

	private static final Level THRESHOLD = Level.INFO;

	@Override
	public FilterReply decide(Marker marker, Logger logger, Level level, String format, Object[] params,
			Throwable t) {
		return level.isGreaterOrEqual(THRESHOLD) ? FilterReply.NEUTRAL : FilterReply.DENY;
	}

}
