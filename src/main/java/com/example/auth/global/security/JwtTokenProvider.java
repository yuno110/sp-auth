package com.example.auth.global.security;

import com.example.auth.account.entity.Role;
import com.example.auth.auth.dto.TokenResponse;
import com.example.auth.global.error.ErrorCode;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.stereotype.Component;

/**
 * 토큰 발급과, Access Token 검증 실패의 판정. <b>이 서비스가 발급하는 유일한 주체다</b> (sp-docs/security.md §2).
 *
 * <p><b>Access Token 은 서명한 JWT 이고 Refresh Token 은 JWT 가 아닌 난수다</b> (sp-docs/api-contract.md §2.1).
 * Refresh Token 에는 서명도 claim 도 없다 — 서버는 저장값과 대조할 뿐 그 값에서 아무것도 읽지 않는다. 그래서
 * {@code Authorization: Bearer} 에 실리면 디코더가 JWT 가 아닌 값으로 거부한다 (sp-docs/api-contract.md §8.5).
 *
 * <p>Claim 은 sp-docs/api-contract.md §6 이 정본이며 <b>세 서비스가 공유하는 계약</b>이다 — Access Token 의 것이다.
 * 임의로 claim 을 더하거나 빼지 않는다.
 *
 * <p><b>{@code nickname} claim 을 넣지 않는다.</b> 닉네임은 member 소유이고 auth 는 그 값을
 * 갖지 않는다. 넣으면 소유하지 않은 값을 서명하는 것이 된다 (sp-docs/api-contract.md §6,
 * sp-docs/adr/0012-auth-as-separate-service.md §3).
 *
 * <p>서명은 {@link JwtEncoder}({@code NimbusJwtEncoder}) 에 맡기고, Access Token 의 검증은 필터 체인이
 * {@code JwtConfig} 의 {@code JwtDecoder}({@code NimbusJwtDecoder}) 로 한다. 직접 서명·검증 로직을 만들지 않는다
 * (sp-docs/tech-stack.md §2, sp-docs/conventions.md §7.2).
 *
 * <p><b>Access Token 의 검증 실패를 에러 코드로 가르는 판정은 {@link #failureCode} 다.</b> 필터 단계
 * ({@code SecurityErrorResponder})가 쓴다. 재발급은 이 판정을 쓰지 않는다 — 본문의 Refresh Token 을 저장된 행과
 * 대조해 판정한다 (sp-docs/requirements/member.md §6.0).
 */
@Component
public class JwtTokenProvider {

	/** sp-docs/api-contract.md §6 이 고정한 발급자 식별자다. */
	public static final String ISSUER = "auth-service";

	/** sp-docs/api-contract.md §6 의 권한 claim 이름. */
	public static final String CLAIM_ROLE = "role";

	/** Refresh Token 의 난수 바이트 수 (sp-docs/api-contract.md §2.1). base64url(패딩 없음)로 43자가 된다. */
	static final int REFRESH_TOKEN_BYTES = 32;

	private static final SecureRandom RANDOM = new SecureRandom();

	private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

	private final JwtEncoder jwtEncoder;
	private final Duration accessTokenValidity;
	private final Duration refreshTokenValidity;

	public JwtTokenProvider(
			JwtEncoder jwtEncoder,
			@Value("${jwt.access-token-validity}") Duration accessTokenValidity,
			@Value("${jwt.refresh-token-validity}") Duration refreshTokenValidity) {
		this.jwtEncoder = jwtEncoder;
		this.accessTokenValidity = accessTokenValidity;
		this.refreshTokenValidity = refreshTokenValidity;
	}

	/**
	 * Access·Refresh 토큰을 함께 발급한다.
	 *
	 * <p>Access Token 은 서명한 JWT 다 (claim 은 sp-docs/api-contract.md §6). <b>Refresh Token 은 서명하지 않는다</b> —
	 * {@link SecureRandom} 32바이트의 base64url(패딩 없음)이다 (sp-docs/api-contract.md §2.1). 그 만료는 토큰이 아니라
	 * 저장된 행의 {@code expires_at} 이 갖는다 ({@link #getRefreshTokenValidity}).
	 *
	 * @param accountId {@code account.id}. 전역 식별자이며 Access Token 의 {@code sub} 가 된다
	 * @param role 권한. Access Token 의 {@code role} claim 이 된다
	 */
	public TokenResponse issue(Long accountId, Role role) {
		// iat 를 초 단위로 끊어 exp - iat 가 설정값과 정확히 같게 한다
		Instant issuedAt = Instant.now().truncatedTo(ChronoUnit.SECONDS);
		return TokenResponse.bearer(
				sign(accountId, role, issuedAt, this.accessTokenValidity),
				refreshToken(),
				this.accessTokenValidity.toSeconds());
	}

	/**
	 * Refresh Token 의 수명(14일, sp-docs/security.md §1). 로그인과 회전이 {@code refresh_token.expires_at} 을 그때의 앱
	 * 시계 + 이 값으로 쓰고, 재발급이 그 값으로 만료를 판정한다 (sp-docs/requirements/member.md §6.0).
	 */
	public Duration getRefreshTokenValidity() {
		return this.refreshTokenValidity;
	}

	/**
	 * 인증 실패를 {@code A001}·{@code A002}·{@code A003} 으로 가른다
	 * (sp-docs/api-contract.md §8.1). 필터 단계가 Access Token 의 검증 실패에 쓰는 판정이다.
	 *
	 * <p><b>예외 타입으로 가른다. 메시지 문자열을 보지 않는다.</b> 근거는
	 * {@code NimbusJwtDecoder#decode} 의 순서다 — 서명 검증이 claim 검증보다 먼저이고,
	 * 서명·형식 오류는 {@code BadJwtException}, 그것을 통과한 뒤의 claim 검증 실패는
	 * {@link JwtValidationException}(= {@code BadJwtException} 의 하위)이다. 따라서
	 * {@code JwtValidationException} 은 <b>서명은 옳고 claim 이 틀린</b> 경우만이다.
	 *
	 * <p>그 claim 검증기는 {@code JwtValidators.createDefault()} 의 둘이다 —
	 * {@code JwtTimestampValidator}(측정: 기본 clock skew 60초)와
	 * {@code X509CertificateThumbprintValidator}(이 서비스의 토큰에는 {@code cnf} claim 이
	 * 없으므로 항상 통과). {@code iss} 검증기는 {@code JwtConfig} 가 붙이지 않았고 {@code nbf}
	 * 는 발급하지 않는다. 그래서 여기서 {@code JwtValidationException} 은 <b>만료</b>다.
	 * {@code JwtConfig} 가 claim 검증기를 더하면 이 전제가 깨지므로 그때 함께 고친다.
	 *
	 * <p>필터 단계의 예외는 {@code InvalidBearerTokenException} 으로 한 겹 감싸여 오므로
	 * (원인은 보존된다) 원인 사슬을 따라간다. {@code JwtException} 이 사슬에 없으면 <b>토큰이
	 * 아예 없는 것</b>이고 {@code A001} 이다.
	 */
	public static ErrorCode failureCode(Throwable failure) {
		for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
			// 하위 타입을 먼저 본다. JwtValidationException 은 JwtException 이기도 하다
			if (cause instanceof JwtValidationException) {
				return ErrorCode.EXPIRED_TOKEN;
			}
			if (cause instanceof JwtException) {
				return ErrorCode.INVALID_TOKEN;
			}
		}
		return ErrorCode.UNAUTHORIZED;
	}

	private String sign(Long accountId, Role role, Instant issuedAt, Duration validity) {
		JwtClaimsSet claims = JwtClaimsSet.builder()
				.subject(String.valueOf(accountId))
				.claim(CLAIM_ROLE, role.name())
				.issuer(ISSUER)
				.issuedAt(issuedAt)
				.expiresAt(issuedAt.plus(validity))
				.build();

		// kid 는 JWK 에서 자동으로 header 에 실린다 (JwtConfig#jwtSigningKey)
		JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).build();
		return this.jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
	}

	/**
	 * 새 Refresh Token. 메일 링크 토큰({@code AccountTokens#generate})과 같은 규칙이지만 그것을 부르지 않는다 — 두 값의 정본이
	 * 따로다(sp-docs/api-contract.md §2.1, sp-docs/requirements/member.md §11.1). 한쪽의 규칙을 바꿔도 다른 쪽이 따라 바뀌지 않게
	 * 한다.
	 */
	private static String refreshToken() {
		byte[] bytes = new byte[REFRESH_TOKEN_BYTES];
		RANDOM.nextBytes(bytes);
		return BASE64URL.encodeToString(bytes);
	}

}
