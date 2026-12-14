package com.example.auth.auth.repository;

import com.example.auth.auth.entity.RefreshToken;
import jakarta.persistence.LockModeType;
import java.time.LocalDateTime;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

	/** 계정당 1행이므로 단건이다 (sp-docs/domain-model.md §2.2). */
	Optional<RefreshToken> findByAccountId(Long accountId);

	/**
	 * <b>재발급이 제시된 값으로 세션을 찾는다</b> — {@code token}(지금 토큰)이나 {@code previous_token}(직전 토큰)이 그 값과
	 * 같은 행이다 (sp-docs/requirements/member.md §6.0). Refresh Token 은 JWT 가 아니어서 행을 찾을 열쇠가 그 값뿐이다. 두 열은
	 * {@code ascii_bin} 이고 {@code previous_token} 에 인덱스가 있다 ({@code V10__refresh_token_exact_lookup.sql},
	 * sp-docs/domain-model.md §2.2·§2.3).
	 *
	 * <p><b>DB 의 비교로 찾은 행이다 — 호출자가 바이트로 같은지 다시 본다.</b> 끝 공백은 이진 콜레이션도 가리지 않을 것이다
	 * (sp-docs/domain-model.md §2.2).
	 *
	 * <p><b>ASCII 밖 글자(코드 포인트가 U+0080 이상)가 든 값을 넘기지 않는다.</b> 두 열은 ascii 라 그 값의 행은 없고, MySQL 은 그런
	 * 값과 이 열의 비교를 거부한다(ERROR 1267, sp-docs/domain-model.md §2.2) — 넘기면 조회가 예외로 끝난다. 호출자가 먼저 거른다
	 * (sp-docs/requirements/member.md §6.0).
	 *
	 * <p><b>판정이 아니어서 잠그지 않는다.</b> 이 토큰이 지금 세션인가는 회전({@link #rotate})과 유예의 잠금 읽기
	 * ({@link #findLatestForUpdate})가 최신 커밋 값으로 정한다.
	 *
	 * <p>맞는 행이 둘이면 예외다 — 하나를 골라 판정하지 않는다. {@code token} 은 UNIQUE 이고 직전 토큰은 같은 행의 앞
	 * 토큰이라 정상이면 생기지 않는다.
	 */
	@Query("select r from RefreshToken r where r.token = :presented or r.previousToken = :presented")
	Optional<RefreshToken> findByTokenOrPreviousToken(@Param("presented") String presented);

	/**
	 * 잠금 읽기({@code SELECT ... FOR UPDATE}). <b>재사용 유예의 판정이 쓴다</b>
	 * (sp-docs/requirements/member.md §6.3).
	 *
	 * <p><b>최신 커밋 값을 읽어야 해서 잠금 읽기다.</b> MySQL InnoDB 의 REPEATABLE READ 에서 잠그지
	 * 않는 읽기는 트랜잭션의 첫 일관 읽기 때 정해진 스냅샷을 본다. 같은 토큰으로 겹친 재발급의
	 * 둘째는 그 스냅샷을 회전 전에 잡았을 수 있어, 첫째의 회전이 보이지 않고 유예를 놓친다.
	 * 잠금 읽기는 스냅샷이 아니라 최신 커밋 값을 읽고, 첫째가 커밋 전이면 기다린다. 판정보다
	 * 먼저 커밋된 행 삭제(탈퇴·로그아웃·비밀번호 변경)는 행이 없는 것으로 보인다.
	 *
	 * <p>트랜잭션 안에서만 부른다 — 잠금은 그 트랜잭션이 끝날 때 풀린다.
	 */
	@Lock(LockModeType.PESSIMISTIC_WRITE)
	@Query("select r from RefreshToken r where r.accountId = :accountId")
	Optional<RefreshToken> findLatestForUpdate(@Param("accountId") Long accountId);

	/**
	 * 회전(Rotation). <b>조건부 UPDATE 하나다.</b> 새 토큰·만료와 함께 직전 토큰(= 제시된 토큰)과
	 * 회전 시각을 <b>같은 문장이</b> 쓴다 (sp-docs/requirements/member.md §6.3,
	 * sp-docs/domain-model.md §2.2).
	 *
	 * <p>반환값은 갱신된 행 수이며 <b>0 이면 회전하지 않은 것이다.</b> 호출자가 반드시 확인한다.
	 * 0 이 나오는 경우는 둘이다 — 행이 이미 삭제됐거나(탈퇴·로그아웃·비밀번호 변경),
	 * {@code currentToken} 이 저장값과 다르다. 뒤쪽은 직전 토큰일 수 있고 그때 재사용 유예를
	 * 판정하는 것은 호출자다 — 이 메서드는 거부하지 않는다.
	 *
	 * <p><b>조회 후 delete + insert 로 하지 않는 이유</b> (sp-docs/requirements/member.md §6):
	 *
	 * <pre>
	 * R1) 재발급: RefreshToken 조회      -&gt; 존재, 계정 활성
	 * D1) 탈퇴:   account.deleted = true; RefreshToken 삭제; COMMIT
	 * R2) 재발급: 옛 행 삭제; 새 행 INSERT; COMMIT   &lt;- 삭제한 행이 되살아난다
	 * </pre>
	 *
	 * <p>되살아나면 탈퇴한 계정이 14일간 토큰을 갱신할 수 있고 "탈퇴 후 최대 30분" 경계가
	 * 무너진다. UPDATE 의 WHERE 가 옛 행의 존재를 조건으로 삼으면 R2 는 0행이 된다.
	 *
	 * <p>HTTP 응답으로의 변환은 재발급 경로가 한다 — 여기서 예외로 바꾸지 않는다.
	 *
	 * @param rotatedAt 앱 시계의 값을 마이크로초로 자른 것 (sp-docs/domain-model.md §2.2)
	 */
	@Modifying(flushAutomatically = true, clearAutomatically = true)
	@Query("""
			update RefreshToken r
			   set r.token = :newToken,
			       r.expiresAt = :newExpiresAt,
			       r.previousToken = :currentToken,
			       r.rotatedAt = :rotatedAt
			 where r.accountId = :accountId
			   and r.token = :currentToken
			""")
	int rotate(@Param("accountId") Long accountId,
			@Param("currentToken") String currentToken,
			@Param("newToken") String newToken,
			@Param("newExpiresAt") LocalDateTime newExpiresAt,
			@Param("rotatedAt") LocalDateTime rotatedAt);

	/**
	 * 로그아웃. <b>대조가 삭제의 조건인 DELETE 하나다</b> (sp-docs/requirements/member.md §6.4).
	 *
	 * <p>그 계정의 행을, 제시된 토큰이 저장된 {@code token} 이나 {@code previous_token} 과 같을
	 * 때만 지운다. 대조한 뒤 따로 지우면 그 사이 커밋된 로그인의 행(새 세션)을 지울 수 있다 —
	 * 회전이 조건부 UPDATE 인 것과 같은 이유다. {@code previous_token} 일치에는 시간 제한이 없다.
	 *
	 * <p><b>ASCII 밖 글자(코드 포인트가 U+0080 이상)가 든 값을 넘기지 않는다.</b> 두 토큰 열은 ascii 라 그 값과 맞는 행은 없고,
	 * MySQL 은 그런 값과 그 열의 비교를 거부한다(ERROR 1267, sp-docs/domain-model.md §2.2). 호출자가 먼저 거른다
	 * (sp-docs/requirements/member.md §6.4).
	 *
	 * @param accountId 검증된 Access Token 의 {@code sub}
	 * @param refreshToken 본문의 토큰. 값의 꼴은 보지 않는다 — 문자열 대조가 판정이다
	 * @return 지운 행 수. 0 이면 맞는 세션이 없었다
	 */
	@Modifying(flushAutomatically = true, clearAutomatically = true)
	@Query("""
			delete from RefreshToken r
			 where r.accountId = :accountId
			   and (r.token = :refreshToken or r.previousToken = :refreshToken)
			""")
	int deleteSession(@Param("accountId") Long accountId, @Param("refreshToken") String refreshToken);

	/**
	 * 그 계정의 행을 대조 없이 지운다. <b>그 계정의 모든 세션을 끝내는 동작이 쓴다.</b> 로그아웃은 쓰지 않는다 —
	 * {@link #deleteSession}.
	 *
	 * <p><b>계정을 조건으로 거는 DELETE 하나다.</b> 지울 때 있는 그 계정의 행이 대상이다. 행을 먼저 읽고 읽은 행을 id 로 지우면
	 * 읽은 뒤에 커밋된 행 — 예: 그 사이에 저장을 끝낸 로그인의 세션 — 이 남는다 (sp-docs/plan/phase2-auth-member.md AU-22).
	 *
	 * <p><b>이 문장은 영속성 컨텍스트를 flush 하고 비운다.</b> 같은 트랜잭션이 앞서 바꾼 엔터티(예: 계정의 비밀번호·
	 * {@code deleted})는 이 DELETE 보다 먼저 나간다 — flush 없이 비우면 그 변경이 저장되지 않는다(AU-22 실측). 앞서 읽은
	 * 엔터티는 준영속이 되어 그 뒤의 변경이 저장되지 않는다 — 이 문장 뒤에 엔터티를 바꾸려면 다시 읽는다.
	 *
	 * @return 지운 행 수. 0 이면 지울 행이 없었다 — 실패가 아니다
	 */
	@Modifying(flushAutomatically = true, clearAutomatically = true)
	@Query("delete from RefreshToken r where r.accountId = :accountId")
	int deleteByAccountId(@Param("accountId") Long accountId);

}
