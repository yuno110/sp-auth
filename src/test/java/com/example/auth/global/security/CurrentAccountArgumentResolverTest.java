package com.example.auth.global.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.auth.global.error.ErrorCode;
import com.example.auth.global.error.TokenAuthenticationException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * {@link CurrentAccountArgumentResolver} 를 직접 부른다 — sp-docs/plan/phase2-auth-member.md AU-34 검증표의
 * 「인증 없이 리졸버를 직접 부른다」 줄이다.
 *
 * <p>HTTP 로는 이 거부에 닿지 않는다 — 필터가 먼저 끊는다. 그래서 리졸버를 직접 부른다. 인자 해석의 다른
 * 거부(토큰의 claim 이 계약 밖)는 HTTP 로 닿으므로 {@code SecurityConfigTest} 가 {@code role} 이 열거 밖이거나
 * {@code iss} 가 계약값이 아닌 토큰으로 본다. 인자 해석의 거부는 모두 {@link TokenAuthenticationException} 이어야
 * 처리기가 그 401 에 챌린지를 싣는다 (sp-docs/api-contract.md §8.5 의 「{@code WWW-Authenticate}」).
 */
class CurrentAccountArgumentResolverTest {

	@Test
	@DisplayName("인증이 없으면 토큰 인증의 거부(TokenAuthenticationException)로 A001 을 던진다")
	void 인증이_없으면_토큰_인증의_거부로_A001_을_던진다() {
		SecurityContextHolder.clearContext();
		try {
			assertThatThrownBy(() -> new CurrentAccountArgumentResolver().resolveArgument(null, null, null, null))
					.as("처리기는 이 하위형일 때만 챌린지를 싣는다 — 그냥 BusinessException 이면 그 401 에 WWW-Authenticate 가 없다")
					.isInstanceOfSatisfying(TokenAuthenticationException.class,
							e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.UNAUTHORIZED));
		} finally {
			SecurityContextHolder.clearContext();
		}
	}

}
