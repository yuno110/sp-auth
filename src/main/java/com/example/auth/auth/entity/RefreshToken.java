package com.example.auth.auth.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.LocalDateTime;
import java.util.Objects;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

/**
 * Refresh Token. 정본: sp-docs/domain-model.md §2.2.
 *
 * <p><b>계정당 1행이다</b> ({@code uk_refresh_account_id}). 재로그인 시 갱신한다.
 *
 * <p>{@code BaseTimeEntity} 를 상속하지 않는다 — 정본의 컬럼 목록에 {@code created_at}·
 * {@code updated_at} 이 없다. 만료 시각은 {@code expires_at} 이 갖는다.
 *
 * <p><b>재발급의 회전(rotation)은 이 엔티티를 갱신해서 하지 않는다.</b> 조건부 UPDATE 로
 * {@code RefreshTokenRepository.rotate(...)} 가 처리한다. 읽고 나서 쓰는 방식은 탈퇴와
 * 겹칠 때 삭제된 행을 되살린다 (sp-docs/requirements/member.md §6).
 *
 * <p><b>로그인의 재발급은 다르다.</b> 저장된 행에 권한을 걸지 않으므로("0행이면 회전 실패"가 성립할
 * 대상이 없다) 찾아서 {@link #renew(String, LocalDateTime)} 로 갱신한다. 지우고 다시 넣으면
 * 로그인마다 {@code id} 가 올라간다 (sp-docs/plan/phase1.md §4 AU-06).
 *
 * <p><b>행 하나가 세션 하나다</b> (sp-docs/domain-model.md §2.2). 로그아웃은 제시된 토큰이 이 행의
 * {@code token} 이나 {@code previousToken} 과 같을 때만 이 행을 지운다
 * ({@code RefreshTokenRepository.deleteSession(...)}, sp-docs/requirements/member.md §6.4).
 */
@Getter
@Entity
@Table(name = "refresh_token")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class RefreshToken {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	/** {@code account.id} 를 가리킨다. 같은 서비스 안이므로 FK 제약을 둔다 (정본 §2.2). */
	@Column(name = "account_id", nullable = false, unique = true)
	private Long accountId;

	/**
	 * 발급된 Refresh Token 원문 — <b>JWT 가 아닌 43자 난수다</b> (sp-docs/api-contract.md §2.1). 재발급이 이 값으로 행을
	 * 찾는다 (sp-docs/requirements/member.md §6.0).
	 *
	 * <p><b>길이 1024 는 그 전의 JWT 를 잰 값이다</b> — 541~557자라 512 로는 들어가지 않았다 (sp-docs/domain-model.md §2.2 의
	 * 측정표, AU-03R). 폭은 그대로 둔다 — 그 전에 저장된 JWT 꼴의 값이 다음 재발급이나 로그인까지 이 열에 남는다.
	 *
	 * <p>문자셋(ascii)과 콜레이션(ascii_bin)은 JPA 로 선언할 수 없고 마이그레이션이 정한다
	 * ({@code V4__widen_refresh_token.sql}, {@code V10__refresh_token_exact_lookup.sql}). 스키마의 출처는 Flyway 하나다.
	 */
	@Column(nullable = false, length = 1024, unique = true)
	private String token;

	@Column(name = "expires_at", nullable = false)
	private LocalDateTime expiresAt;

	/**
	 * 직전 토큰 — 마지막 회전에서 제시된 토큰. 재사용 유예와 로그아웃의 대조에 쓰고, 재발급이 이 값으로도 행을 찾는다
	 * (sp-docs/domain-model.md §2.2, sp-docs/requirements/member.md §6.0·§6.3·§6.4). 폭·문자셋·콜레이션은
	 * {@link #token} 과 같다({@code V5__add_refresh_token_previous.sql}, {@code V10__refresh_token_exact_lookup.sql}).
	 *
	 * <p>회전이 쓰고({@code RefreshTokenRepository.rotate(...)}) 로그인이 비운다({@link #renew}).
	 */
	@Column(name = "previous_token", length = 1024)
	private String previousToken;

	/**
	 * 마지막 회전 시각. 컬럼은 {@code DATETIME(6)} 이고 앱 시계의 값을 마이크로초로 잘라 넣는다.
	 * 유예의 시작이지 만료가 아니다 (sp-docs/domain-model.md §2.2, sp-docs/requirements/member.md
	 * §6.0). 로그인이 비운다.
	 */
	@Column(name = "rotated_at")
	private LocalDateTime rotatedAt;

	@Builder
	private RefreshToken(Long accountId, String token, LocalDateTime expiresAt) {
		this.accountId = accountId;
		this.token = token;
		this.expiresAt = expiresAt;
	}

	/**
	 * 발급값을 교체한다. <b>로그인이 쓴다</b> — 행을 지우고 다시 넣지 않기 위해서다
	 * (sp-docs/plan/phase1.md §4 AU-06, sp-docs/conventions.md §2).
	 *
	 * <p><b>재발급(AU-07)의 회전에는 쓰지 않는다.</b> 거기서는 저장된 행이 자격증명이므로
	 * 조건부 UPDATE({@code RefreshTokenRepository.rotate(...)})여야 한다 — 이 메서드로 하면
	 * 탈퇴와 겹칠 때 지운 행이 되살아난다 (sp-docs/requirements/member.md §6).
	 *
	 * <p><b>직전 토큰과 회전 시각을 비운다.</b> 로그인은 새 세션이므로 옛 세션의 토큰이 유예로 새
	 * 세션을 얻거나 로그아웃으로 새 세션의 행을 지우지 못하게 한다
	 * (sp-docs/requirements/member.md §6.3·§6.4).
	 *
	 * <p>{@code accountId} 는 바꾸지 않는다. 그것이 바뀌면 다른 계정의 행이다.
	 */
	public void renew(String token, LocalDateTime expiresAt) {
		this.token = token;
		this.expiresAt = expiresAt;
		this.previousToken = null;
		this.rotatedAt = null;
	}

	@Override
	public boolean equals(Object o) {
		if (this == o) {
			return true;
		}
		if (!(o instanceof RefreshToken other)) {
			return false;
		}
		return this.id != null && this.id.equals(other.id);
	}

	@Override
	public int hashCode() {
		return Objects.hashCode(this.id);
	}

}
