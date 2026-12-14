package com.example.auth.global.security;

import com.example.auth.account.entity.Role;
import com.example.auth.global.error.ErrorCode;
import com.example.auth.global.error.TokenAuthenticationException;
import org.springframework.core.MethodParameter;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

/**
 * {@link CurrentAccount} 파라미터를 검증된 JWT 에서 채운다.
 *
 * <p>등록은 {@code global/config/WebConfig} 가 한다.
 *
 * <p>인증이 없거나 principal 이 JWT 가 아니면 조용히 {@code null} 을 넣지 않고 예외를 던진다.
 * 기본값으로 메우면 인증 실패가 "익명 사용자"로 위장된다 (sp-docs/security.md §7).
 *
 * <p>거부는 {@link TokenAuthenticationException} 으로 던진다 — 토큰 인증이 거부한 401 이라 처리기가 그 코드의
 * 챌린지를 {@code WWW-Authenticate} 로 싣는다 (sp-docs/api-contract.md §8.5 의 「{@code WWW-Authenticate}」).
 */
@Component
public class CurrentAccountArgumentResolver implements HandlerMethodArgumentResolver {

	@Override
	public boolean supportsParameter(MethodParameter parameter) {
		return parameter.hasParameterAnnotation(CurrentAccount.class)
				&& LoginAccount.class.isAssignableFrom(parameter.getParameterType());
	}

	@Override
	public Object resolveArgument(
			MethodParameter parameter,
			ModelAndViewContainer mavContainer,
			NativeWebRequest webRequest,
			WebDataBinderFactory binderFactory) {

		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
		if (authentication == null || !(authentication.getPrincipal() instanceof Jwt jwt)) {
			throw new TokenAuthenticationException(ErrorCode.UNAUTHORIZED);
		}
		return toLoginAccount(jwt);
	}

	private LoginAccount toLoginAccount(Jwt jwt) {
		// sub·role·iss 는 api-contract.md §6 의 계약이고, 이 서비스는 그 계약을 디코더가 아니라 여기서 본다
		// (tech-stack.md §2.1 의 집행 지점 표). 없거나 모르는 값이면 토큰이 잘못된 것이다. iss 는 claim 의 문자열을
		// 계약값과 글자 그대로 견준다 — 다듬거나 대소문자를 접지 않는다. Jwt#getIssuer() 는 값을 URL 로 바꾸는 접근자라
		// 계약값에서 예외를 던진다
		if (!JwtTokenProvider.ISSUER.equals(jwt.getClaimAsString(JwtClaimNames.ISS))) {
			throw new TokenAuthenticationException(ErrorCode.INVALID_TOKEN);
		}
		try {
			return new LoginAccount(
					Long.valueOf(jwt.getSubject()),
					Role.valueOf(jwt.getClaimAsString(JwtTokenProvider.CLAIM_ROLE)));
		} catch (IllegalArgumentException | NullPointerException e) {
			throw new TokenAuthenticationException(ErrorCode.INVALID_TOKEN);
		}
	}

}
