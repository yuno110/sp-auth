package com.example.auth.global.error;

/**
 * 토큰 인증이 요청을 거부했다 — 핸들러의 인자 해석({@code @CurrentAccount})이 인증이 없거나({@code A001}) 토큰이
 * 계약 밖이면({@code A002}) 던진다. {@link GlobalExceptionHandler} 는 이 하위형일 때만 그 코드의 챌린지
 * ({@link ErrorCode#challenge()})를 {@code WWW-Authenticate} 로 싣는다 (sp-docs/api-contract.md §8.5 의
 * 「{@code WWW-Authenticate}」).
 *
 * <p><b>코드가 아니라 예외의 종류로 가른다.</b> 재발급이 본문의 Refresh Token 을 거부한 것도 같은 코드의
 * {@link BusinessException} 이고 그 401 에는 싣지 않는다 (sp-docs/api-contract.md §2.1, sp-docs/conventions.md
 * §6.1). 그래서 재발급은 이 하위형을 던지지 않는다.
 *
 * <p>{@link BusinessException} 은 세 서비스의 복제 대상이라 고치지 않고 넓힌다 (sp-docs/conventions.md §7.1).
 */
public class TokenAuthenticationException extends BusinessException {

	public TokenAuthenticationException(ErrorCode errorCode) {
		super(errorCode);
	}

}
