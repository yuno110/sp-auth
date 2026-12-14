package com.example.auth.auth.service;

import com.example.auth.account.dto.AccountCreateRequest;
import com.example.auth.account.entity.Account;
import com.example.auth.account.repository.AccountRepository;
import com.example.auth.auth.dto.LoginRequest;
import com.example.auth.auth.dto.LogoutRequest;
import com.example.auth.auth.dto.ReissueRequest;
import com.example.auth.auth.dto.TokenResponse;
import com.example.auth.auth.entity.RefreshToken;
import com.example.auth.auth.repository.RefreshTokenRepository;
import com.example.auth.global.error.BusinessException;
import com.example.auth.global.error.ErrorCode;
import com.example.auth.global.security.JwtTokenProvider;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;

/**
 * 세션·토큰 유스케이스. 정본: sp-docs/requirements/member.md §1 (MR-04·MR-05·MR-06) §6,
 * sp-docs/security.md §4, sp-docs/api-contract.md §2.1 §9.2.
 *
 * <p>AU-06 이 만들고 AU-07(재발급·로그아웃)이 확장했다 (sp-docs/plan/phase1.md §2.3). 2차의 AU-16 이 로그인에
 * 미인증 차단(403 {@code AU006})을, AU-18 이 로그인 잠금(sp-docs/requirements/member.md §12)을 더했다
 * (sp-docs/plan/phase2-auth-member.md).
 *
 * <p><b>프로필 존재를 보지 않는다.</b> "계정만 있고 프로필이 없는 상태"는 정상이며 그 상태에서
 * 로그인이 되어야 한다 (sp-docs/requirements/member.md §3 규칙 3). auth 는 프로필을 소유하지
 * 않으므로 확인할 수단도 없다 — 이 클래스에 member 를 호출하는 경로가 없는 것이 그 구현이다.
 */
@Service
public class AuthService {

	/**
	 * 직전 Refresh Token 의 재사용 유예. 회전 시각부터 10초다 (sp-docs/requirements/member.md §6.3,
	 * sp-docs/api-contract.md §2.1).
	 */
	static final Duration REUSE_GRACE = Duration.ofSeconds(10);

	private final AccountRepository accountRepository;
	private final RefreshTokenRepository refreshTokenRepository;

	/** BCrypt strength 10. 빈은 AU-04 의 {@code SecurityConfig} 가 만든다 (sp-docs/security.md §1). */
	private final PasswordEncoder passwordEncoder;

	/**
	 * 발급은 AU-04 의 산출물에 맡긴다 — Access Token 은 서명한 JWT(Claim 계약은 sp-docs/api-contract.md §6)이고 Refresh Token 은
	 * JWT 가 아닌 난수다(sp-docs/api-contract.md §2.1).
	 */
	private final JwtTokenProvider jwtTokenProvider;

	/**
	 * 로그인 잠금의 카운터. 이 서비스와 다른 빈이고, 판정·세기·0 으로 하기를 저마다 새 트랜잭션에서 곧바로 커밋한다
	 * (sp-docs/conventions.md §1.1, sp-docs/requirements/member.md §12.2).
	 */
	private final LoginAttemptService loginAttemptService;

	/**
	 * 로그인의 저장 트랜잭션 — 계정을 다시 읽어 검증 때와 견주고, 발급한 Refresh Token 을 저장한다. 로그인 전체가 아니라 그
	 * 일만 감싼다 — 이유는 {@link #login} 에 있다. 이름은 {@code @Transactional} 이 메서드에 붙이는 이름의 모양을 따른다.
	 */
	private final TransactionTemplate storeTransaction;

	/**
	 * 계정이 없거나 탈퇴했을 때 비교 대상으로 쓰는 더미 해시. 결과는 쓰지 않고 버린다
	 * (sp-docs/security.md §4.1).
	 *
	 * <p><b>상수로 두지 않는다.</b> 기동 시 임의 값으로 한 번 인코딩해 메모리에만 둔다 —
	 * BCrypt 모양의 리터럴을 커밋하면 sp-docs/requirements/member.md §10.2 에 걸리고, 어떤
	 * 비밀번호의 해시도 아니어야 한다.
	 */
	private final String dummyPasswordHash;

	/**
	 * 앱 시계. 회전 시각과 유예의 판정 시각, Refresh Token 의 만료 시각({@code expires_at})과 그 판정 시각이 같은 이 시계에서
	 * 나온다 (sp-docs/domain-model.md §2.2, sp-docs/requirements/member.md §6.0). DB 의 {@code NOW()} 를 쓰지 않는다.
	 */
	private final Clock clock;

	public AuthService(
			AccountRepository accountRepository,
			RefreshTokenRepository refreshTokenRepository,
			PasswordEncoder passwordEncoder,
			JwtTokenProvider jwtTokenProvider,
			LoginAttemptService loginAttemptService,
			PlatformTransactionManager transactionManager,
			Clock clock) {

		this.accountRepository = accountRepository;
		this.refreshTokenRepository = refreshTokenRepository;
		this.passwordEncoder = passwordEncoder;
		this.jwtTokenProvider = jwtTokenProvider;
		this.loginAttemptService = loginAttemptService;
		this.storeTransaction = new TransactionTemplate(transactionManager);
		this.storeTransaction.setName(AuthService.class.getName() + ".storeRefreshToken");
		this.clock = clock;
		// 맞출 평문이 없는 값이어야 한다. 기동마다 달라도 무해하다 — 비교 시간만 필요하다
		this.dummyPasswordHash = passwordEncoder.encode(UUID.randomUUID().toString());
	}

	/**
	 * MR-04 — 로그인 (sp-docs/security.md §4).
	 *
	 * <p><b>로그인 전체를 한 트랜잭션으로 감싸지 않는다.</b> 검증({@link #authenticate})은 트랜잭션 밖에서 하고, 계정을 다시 읽어
	 * 견주는 일과 발급한 Refresh Token 의 저장만 {@link #storeTransaction} 으로 짧게 연다. 검증의 BCrypt 비교 동안 트랜잭션이
	 * 연결을 쥐고 있으면, 비교 뒤의 잠금 판정·세기가 {@link LoginAttemptService} 의 새 트랜잭션으로 연결을 하나 더 얻어 로그인
	 * 하나가 연결 둘을 쥔다. 2026-11-16 AU-18 리뷰가 그 구조를 H2 에서 쟀다 — 풀 2·대기 3초에서 BCrypt 뒤에 맞춘 동시 로그인
	 * 둘이 서로 쥔 연결을 기다리다 둘 다 연결을 얻지 못했고(500 {@code C005}), 실패를 하나도 세지 못했다. 계정 조회는 트랜잭션
	 * 밖의 리포지터리 호출이라 조회가 끝나면 연결을 돌려준다 — {@code spring.jpa.open-in-view} 가 꺼져 있어(application.yml)
	 * 요청이 영속성 컨텍스트와 그 연결을 붙들지 않는다. {@code LoginConnectionPoolTest} 가 BCrypt 뒤에 빌려 간 연결이 없는 것을
	 * 본다.
	 *
	 * <p><b>검증과 저장이 다른 트랜잭션이라 저장이 계정을 다시 읽는다</b>({@link #storeRefreshToken}). 그 사이에 비밀번호
	 * 변경·재설정·탈퇴가 커밋될 수 있다. 2026-11-17 AU-18 리뷰가 H2 에서 로그인을 BCrypt 비교 뒤에 세워 두고 그 사이에
	 * 비밀번호 변경을 커밋했더니, 다시 읽지 않는 저장이 옛 비밀번호의 로그인에 200 을 주고 {@code refresh_token} 에 행을
	 * 넣었고 그 토큰으로 재발급도 됐다 — 비밀번호를 바꾸면 새 세션은 만들 수 없어야 한다 (sp-docs/security.md §5.3).
	 *
	 * <p>인증에 실패하면 저장 전에 예외로 끝나므로 {@code refresh_token} 에 행이 생기지 않는다.
	 *
	 * <p><b>잠금 카운터는 이 저장과도 다른 트랜잭션이다.</b> 판정·세기·0 으로 하기는 {@link LoginAttemptService} 가 연 새
	 * 트랜잭션에서 곧바로 커밋된다 — 실패·잠금·미인증의 응답이 예외로 끝나도 센 것과 0 으로 한 것이 남는다
	 * (sp-docs/requirements/member.md §12.2). 저장 트랜잭션은 검증이 끝난 뒤에 열리므로 그 트랜잭션들과 겹치지 않는다.
	 */
	public TokenResponse login(LoginRequest request) {
		Account account = authenticate(request);

		TokenResponse tokens = this.jwtTokenProvider.issue(account.getId(), account.getRole());
		this.storeTransaction.executeWithoutResult(status -> storeRefreshToken(account, tokens.refreshToken()));
		return tokens;
	}

	/**
	 * 이메일·비밀번호를 검증한다. 판정 순서는 sp-docs/requirements/member.md §12.1 의 1~6 이고 각 단계 앞의 주석이 그
	 * 번호를 단다.
	 *
	 * <p><b>잠금은 비밀번호 비교 뒤이고 인증 여부보다 앞이다.</b> 잠겨 있으면 비밀번호가 맞든 틀리든, 계정이 있든 없든
	 * 401 {@code AU005} 하나다 — 잠금 응답이 비밀번호로 갈리면 잠긴 동안 추측을 확인하는 수단이 된다(§12.1). 잠긴 동안에는
	 * 맞는 비밀번호로도 {@code AU006} 을 보지 못한다.
	 *
	 * <p><b>비밀번호가 맞고 미인증이면 403 {@code AU006} 이다</b> (2차 AU-16, sp-docs/requirements/member.md §3 규칙 11).
	 * 그 판정은 비밀번호가 맞은 뒤에만 한다 (§12.1 의 5 가 4 뒤에 있다).
	 *
	 * <p><b>실패 이유를 구분해 내보내지 않는다.</b> 없는 이메일·비밀번호 불일치·탈퇴 계정이 모두
	 * 같은 {@code AU003}(401, 같은 메시지)이다 (sp-docs/plan/phase1.md §4 AU-06). 구분하면 이메일
	 * 존재 여부를 알려주는 열거 취약점이 된다. 셋 다 그 이메일의 키로 똑같이 세어 잠금도 같다 — 없는 이메일이 잠기지 않으면
	 * 잠금 여부가 계정의 존재를 알려준다(§12.1). 그래서 <b>로그로도 가르지 않는다</b> — 정본은 로그인 실패의 로깅을
	 * 요구하지 않고(sp-docs/nfr.md §5, sp-docs/conventions.md §8), {@code GlobalExceptionHandler} 가 남기는 것은 에러
	 * 코드 하나다. 카운터가 세지 못한 실패에 남기는 WARN 에도 이메일·계정이 없다.
	 *
	 * <p><b>응답 시간으로도 구분되지 않는다</b> (sp-docs/security.md §4.1). 계정이 없거나
	 * 탈퇴했을 때 BCrypt 비교를 건너뛰면 그 경로만 48ms 빨라져 이메일 존재 여부가 드러난다.
	 * 그래서 <b>세 실패 경로와 잠긴 경로가 모두 {@code matches} 를 정확히 한 번 수행한다</b> — 비교 대상이
	 * 없을 때는 {@link #dummyPasswordHash} 를 쓰고 결과를 버린다. 불일치와 정상이 구분되지 않는
	 * 것은 BCrypt 비교 자체가 보장한다.
	 */
	private Account authenticate(LoginRequest request) {
		String email = request.email();

		// 1) 자격증명이 비었거나 이메일이 100자를 넘으면 계정을 조회하지 않고 세지 않는다.
		// matches() 에 null 을 넘기면 IllegalArgumentException 이 500 C005 로 새어 나간다.
		// 100자는 이메일의 최대 길이이자 잠금 키 컬럼의 폭이다 — 키는 입력과 길이가 같다. 넘는 입력은 콜레이션이 같게
		// 보는 표기로만 계정에 닿고, 그 길로 닿으면서 세지 않으면 잠금 없이 추측할 수 있다(§12.1). 길이는 가입의
		// @Size 와 같은 단위(UTF-16)로 잰다 — 그 길이 이하의 키는 문자 수로 재는 컬럼에 들어간다.
		// 이 경로는 입력만 보고 계정에 대해 아무것도 알려주지 않으므로 시간을 맞출 대상이 아니다
		if (!StringUtils.hasText(email) || !StringUtils.hasText(request.password())
				|| email.length() > AccountCreateRequest.EMAIL_MAX_LENGTH) {
			throw loginFailed();
		}

		// 2) 계정 조회(활성만) + BCrypt 비교 정확히 한 번.
		// 탈퇴 계정을 "없음"과 같은 자리에 둔다. 여기서 갈라 비교를 건너뛰면 "그 이메일은
		// 존재하되 탈퇴했다"가 시간으로 드러난다 (sp-docs/security.md §4.1).
		// 탈퇴 계정 거부 자체는 sp-docs/requirements/member.md §3 규칙 5 가 요구한다
		Account account = this.accountRepository.findByEmail(email)
				.filter(Account::isActive)
				.orElse(null);

		// 비교를 조건부로 만들지 않는다. 계정이 없으면 더미 해시와 비교하고 결과를 버린다
		boolean matched = this.passwordEncoder.matches(
				request.password(),
				(account != null) ? account.getPassword() : this.dummyPasswordHash);

		// 3) 잠겨 있으면 비밀번호와 무관하게 AU005. 세지 않는다. 판정은 BCrypt 비교 뒤의 최신 커밋 값을 읽는다 — 읽는 방법은
		// LoginAttemptService#isLocked 에 있다
		if (this.loginAttemptService.isLocked(email)) {
			throw loginLocked();
		}

		// 4) 계정 없음·탈퇴·비밀번호 불일치 — 센다. 이번 실패로 잠갔거나 그 사이 다른 시도가 잠갔으면 AU005
		if (account == null || !matched) {
			throw this.loginAttemptService.countFailure(email) ? loginLocked() : loginFailed();
		}

		// 5)·6) 비밀번호가 맞았다 — 카운터를 0 으로. 미인증의 AU006 도 이 뒤라 0 이 된다(§12.2)
		this.loginAttemptService.reset(email);

		// 5) 미인증은 비밀번호가 맞은 뒤에만 드러낸다 — 403 AU006 이 알려주는 것(이 이메일과 비밀번호의 계정이
		// 있다)은 비밀번호를 아는 사람만 얻는다. 틀린 비밀번호는 미인증이어도 4) 의 AU003 이다
		// (sp-docs/requirements/member.md §3 규칙 11·§12.1 의 5, sp-docs/api-contract.md §2.1).
		// 발급·저장보다 먼저 끝나므로 토큰을 주지 않고 Refresh Token 도 저장하지 않는다
		if (account.getEmailVerifiedAt() == null) {
			throw new BusinessException(ErrorCode.EMAIL_NOT_VERIFIED);
		}
		return account;
	}

	/**
	 * MR-05 — 토큰 재발급 (sp-docs/requirements/member.md §6·§6.0, sp-docs/security.md §4).
	 *
	 * <p><b>제시된 값으로 행을 찾아 판정한다.</b> Refresh Token 은 JWT 가 아니어서 서명도 {@code sub} 도 없다
	 * (sp-docs/api-contract.md §2.1). 지금 토큰이나 직전 토큰이 그 값과 바이트로 같은 행이 세션이고, 없으면 {@code A002} 다.
	 * <b>값의 꼴은 보지 않는다</b> — 그 전에 발급돼 저장된 JWT 꼴의 값도 서명·{@code exp} 를 보지 않고 같은 판정을 받는다.
	 * 만료는 그 값이 지금 토큰일 때 <b>그 행의 {@code expires_at}</b> 이 정한다 — 판정 시각이 그 값과 같거나 뒤면 {@code A003}
	 * 이다. 직전 토큰은 아래 유예가 판정한다.
	 *
	 * <p><b>ASCII 밖 글자가 든 값은 어느 행에도 없다 — 행을 찾지 않고 {@code A002} 다</b> (sp-docs/requirements/member.md §6.0).
	 * 두 토큰 열은 ascii 라 코드 포인트가 U+0080 이상인 글자를 담지 못하고, MySQL 은 그런 값과 그 열의 비교를 거부한다
	 * (sp-docs/domain-model.md §2.2) — 그 값으로 행을 찾으면 응답이 500 이 된다. 그래서 빈 값의 {@code A001} 뒤, 행을 찾기 전에
	 * 제시값의 글자를 본다({@link #containsNonAscii}). 값의 꼴을 보는 검사가 아니다 — 서명·{@code exp}·base64url 의 글자를 보지
	 * 않고, ASCII 만의 값은 글자가 무엇이든 위대로 행을 찾는다.
	 *
	 * <p><b>조회와 {@code account.deleted} 확인이 같은 트랜잭션이고, 회전은 조건부 UPDATE 다.</b>
	 * 그러지 않으면 탈퇴와 겹칠 때 삭제한 행이 되살아나 탈퇴 계정이 14일간 갱신할 수 있다
	 * (정본 §6 의 R1/D1/R2). <b>{@code RefreshToken.renew()} 를 쓰지 않는다</b> — 그것은 AU-06 이
	 * 로그인용으로 만든 것이고, 여기서는 저장된 행 자체가 자격증명이므로 "옛 행이 있어야 쓸 수
	 * 있다"는 조건이 WHERE 에 있어야 한다 (sp-docs/plan/phase1.md §4 AU-07).
	 *
	 * <p><b>탈퇴 계정의 행이 남아도 여기서 막힌다.</b> 로그인의 저장은 계정을 잠금 읽기로 다시 읽어 그때 탈퇴한 계정이면
	 * 저장하지 않는다({@link #storeRefreshToken}). 재발급은 그것에 기대지 않는다 — {@code deleted} 를 같은
	 * 트랜잭션에서 검사하는 한 탈퇴 계정의 행으로는 아무것도 할 수 없다.
	 *
	 * <p><b>직전 토큰에는 회전 뒤 10초의 유예가 있다</b> (sp-docs/requirements/member.md §6.3).
	 * 회전이 0행이고 제시된 토큰이 직전 토큰이며 유예 안이면, 다시 회전하지 않고 새 Access Token
	 * 과 <b>지금 저장된</b> Refresh Token 을 준다 — {@link #withinReuseGrace}.
	 *
	 * <p>거부는 만료만 {@code A003} 이고 나머지는 모두 {@code A002} 다 — 행이 없는 것(로그아웃·탈퇴·어느 행에도 없는 값),
	 * 바이트로 같지 않은 것, 저장값과도 유예 안의 직전 토큰과도 다른 것(유예 밖의 직전 토큰·그보다 앞의 토큰·Access Token),
	 * 탈퇴 계정의 유효 토큰. <b>사유를 구분해 내보내지 않는다</b> (sp-docs/api-contract.md §2.1) — 어느 쪽이
	 * 틀렸는지 알려주면 탈퇴 여부나 세션 존재가 드러난다.
	 */
	@Transactional
	public TokenResponse reissue(ReissueRequest request) {
		// 토큰이 아예 없으면 A001 이다 — 제시된 자격증명이 없으므로 A002(유효하지 않은 토큰)가 아니다
		// (sp-docs/api-contract.md §8.1). 아래 조회에 넘기면 어느 행과도 맞지 않아 A002 가 된다 — 그 전에 끊는다
		if (!StringUtils.hasText(request.refreshToken())) {
			throw new BusinessException(ErrorCode.UNAUTHORIZED);
		}
		String presented = request.refreshToken();

		// ASCII 밖 글자가 든 값은 어느 행에도 없다 — DB 에 묻지 않고 A002 다 (§6.0). 물으면 MySQL 이 ascii 열과의 비교를 거부한다.
		// 빈 값의 A001 이 이 앞이다
		if (containsNonAscii(presented)) {
			throw invalidToken();
		}

		// --- 아래가 한 트랜잭션이다 (sp-docs/requirements/member.md §6) ---

		// 어느 세션인가 — 지금 토큰이나 직전 토큰이 제시값과 같은 행. 값의 꼴은 보지 않는다 (§6.0).
		// 이 조회는 판정이 아니다 — 지금 세션인가는 아래 회전의 WHERE 와 유예의 잠금 읽기가 최신 커밋 값으로 정한다.
		// 직전 토큰은 여기를 지나 회전의 WHERE 에서 0행이 된다 — 회전이 실제로 판정하는지를 단일 스레드의 테스트로도 본다
		RefreshToken session = this.refreshTokenRepository.findByTokenOrPreviousToken(presented)
				.orElseThrow(AuthService::invalidToken);

		// 「같은」 은 바이트가 같다는 뜻이다 (§6.0). DB 의 비교는 콜레이션에 따라 대소문자만 다른 값으로도 행을 찾고, 끝 공백은
		// 이진 콜레이션도 가리지 않을 것이다. 그런 값을 여기서 거르지 않으면 지금 토큰이 아니라고 읽혀 아래 만료를 건너뛰고,
		// 회전의 WHERE(DB 의 비교)가 1행이 되어 새 세션이 나온다
		boolean currentToken = presented.equals(session.getToken());
		if (!currentToken && !presented.equals(session.getPreviousToken())) {
			throw invalidToken();
		}

		// 만료 — 지금 토큰이면 그 행의 expires_at 이 정한다. 판정 시각이 그 값과 같거나 뒤면 A003 이다. 판정 시각은 expires_at 을
		// 만든 것과 같은 앱 시계다. 직전 토큰은 만료를 따로 보지 않는다 — 아래 유예가 판정한다 (§6.0)
		if (currentToken && !LocalDateTime.now(this.clock).isBefore(session.getExpiresAt())) {
			throw new BusinessException(ErrorCode.EXPIRED_TOKEN);
		}
		Long accountId = session.getAccountId();

		// 탈퇴 계정은 재발급받을 수 없다 (sp-docs/requirements/member.md §3 규칙 5).
		// 이 검사가 조회·회전과 같은 트랜잭션에 있어야 한다 — 밖으로 빼면 탈퇴 커밋과
		// 겹치는 창이 생긴다. 유예 경로도 이 검사를 지난 뒤다 (§6.3 "계정 활성 검사는 회전과 같다")
		Account account = this.accountRepository.findById(accountId)
				.filter(Account::isActive)
				.orElseThrow(AuthService::invalidToken);

		TokenResponse tokens = this.jwtTokenProvider.issue(account.getId(), account.getRole());

		// 회전. 조건부 UPDATE 하나가 새 토큰·만료·직전 토큰·회전 시각을 함께 쓴다 (§6.3).
		// 만료는 회전 때의 앱 시계 + 14일이다 — 회전마다 그때부터 다시 센다 (§6.0).
		// 회전 시각은 앱 시계를 마이크로초로 자른 값이다 — DATETIME(6) 에 넘는 소수부를 MySQL 이
		// 반올림하면 저장값이 실제 회전보다 늦어질 수 있다 (sp-docs/domain-model.md §2.2).
		//
		// 값이 같은 회전도 1행이다 — 드라이버가 found rows 를 돌려주기 때문이다. Refresh Token 이 난수라 그 회전은 일어나지
		// 않을 것으로 보지만, JDBC URL 에 useAffectedRows=true 를 두지 않는 규칙은 그대로다 (정본 §6.1)
		int rotated = this.refreshTokenRepository.rotate(
				accountId, presented, tokens.refreshToken(), refreshTokenExpiresAt(),
				LocalDateTime.now(this.clock).truncatedTo(ChronoUnit.MICROS));
		if (rotated == 1) {
			return tokens;
		}

		// 0행 — 그 사이 행이 사라졌거나(탈퇴·로그아웃·비밀번호 변경 커밋), 제시된 토큰이
		// 저장값과 다르다. 뒤쪽이 유예 안의 직전 토큰이면 회전하지 않고 지금 저장된 값을 준다
		String current = this.refreshTokenRepository.findLatestForUpdate(accountId)
				.filter(this::withinReuseGrace)
				.filter(row -> presented.equals(row.getPreviousToken()))
				.map(RefreshToken::getToken)
				.orElseThrow(AuthService::invalidToken);
		return TokenResponse.bearer(tokens.accessToken(), current, tokens.accessTokenExpiresIn());
	}

	/**
	 * 판정 시각이 회전 시각 + 10초 이하인가 (sp-docs/domain-model.md §2.2,
	 * sp-docs/requirements/member.md §6.3).
	 *
	 * <p>판정 시각은 회전 시각을 기록한 것과 같은 앱 시계의 값이고 <b>자르지 않는다.</b> 회전 시각은
	 * 잘라서 저장했으므로 유예는 회전부터 10초에서 1마이크로초 미만 짧을 수 있고 앱 시계 기준으로
	 * 길어지지 않는다.
	 *
	 * <p>이 판정은 행을 쓰지 않는다 — 유예 응답이 {@code rotated_at} 을 밀지 않으므로 유예는
	 * 회전 한 번에 10초다. 로그인이 {@code rotated_at} 을 비우므로 비어 있으면 유예가 없다.
	 *
	 * @param row {@code findLatestForUpdate} 가 읽은 최신 커밋 값. 스냅샷 읽기로 얻은 행을
	 *         넘기지 않는다 — 이유는 그 메서드에 있다
	 */
	private boolean withinReuseGrace(RefreshToken row) {
		LocalDateTime rotatedAt = row.getRotatedAt();
		return rotatedAt != null
				&& !LocalDateTime.now(this.clock).isAfter(rotatedAt.plus(REUSE_GRACE));
	}

	/**
	 * MR-06 — 로그아웃 (sp-docs/requirements/member.md §6.4, sp-docs/api-contract.md §2.1 §9.5).
	 *
	 * <p><b>제시한 세션의 행만 지운다.</b> 그 계정의 행을, 본문의 Refresh Token 이 저장된 토큰이나
	 * 직전 토큰과 같을 때만 지운다. 계정당 1행이므로 같은 계정의 새 로그인이 행을 바꾼 뒤 늦게
	 * 도착한 옛 세션의 로그아웃은 맞지 않아 새 세션을 지우지 않는다. <b>대조와 삭제가 DELETE
	 * 하나다</b> — 따로 하면 그 사이 커밋된 로그인의 행을 지울 수 있다.
	 *
	 * <p><b>멱등이다.</b> 맞지 않거나 행이 없으면 아무것도 하지 않는다. 값의 꼴은 보지 않는다 — 문자열 대조가 판정이어서, 그 전에
	 * 저장된 JWT 꼴의 값도 서명을 보지 않고, 만료된 토큰(행의 {@code expires_at} 이나 JWT 의 {@code exp} 가 지났다)도 문자열이
	 * 맞으면 지운다.
	 *
	 * <p><b>ASCII 밖 글자가 든 값은 맞는 행이 없다 — 대조하지 않고 아무것도 하지 않는다</b> (sp-docs/requirements/member.md §6.4).
	 * 까닭은 {@link #reissue} 의 같은 문단이다 — 그 값을 DELETE 의 조건에 실으면 MySQL 이 그 비교를 거부한다. 누락·빈 값은 그
	 * 앞에서 컨트롤러의 검증이 400 {@code C001} 로 끊는다({@link LogoutRequest}).
	 *
	 * <p>Access Token 은 서버에 상태가 없어 즉시 무효화되지 않는다. 최대 노출은 그 만료까지다
	 * (sp-docs/api-contract.md §6, sp-docs/security.md §5.3).
	 *
	 * @param accountId 검증된 Access Token 의 {@code sub}. 본문의 식별자를 쓰지 않는다
	 *         (sp-docs/security.md §4)
	 */
	@Transactional
	public void logout(Long accountId, LogoutRequest request) {
		String presented = request.refreshToken();
		if (containsNonAscii(presented)) {
			return;
		}
		this.refreshTokenRepository.deleteSession(accountId, presented);
	}

	/**
	 * 제시값에 ASCII 밖 글자 — 코드 포인트가 U+0080 이상인 글자 — 가 하나라도 있는가 (sp-docs/requirements/member.md §6.0·§6.4).
	 * 있으면 그 값은 두 토큰 열(ascii, sp-docs/domain-model.md §2.2)의 어느 행에도 없으므로 재발급과 로그아웃이 DB 에 보내기 전에
	 * 거른다.
	 *
	 * <p><b>받은 문자열 그대로를 본다</b> — 요청 본문을 풀어 낸 문자열의 글자를 모두 본다. 다듬거나 정규화(예: NFKC)하거나 그 글자를
	 * 지우거나 바꾸지 않는다 — 전각 글자처럼 호환 정규화가 ASCII 로 바꾸는 글자가 든 값이 다른 값(예: 지금 토큰)으로 읽힌다.
	 * <b>값의 꼴을 보지 않는다</b> — ASCII 의 어느 글자도 거르지 않는다.
	 *
	 * @param presented 빈 값이 아니다 — 재발급은 {@code A001} 로, 로그아웃은 컨트롤러의 검증으로 먼저 거른다
	 */
	private static boolean containsNonAscii(String presented) {
		return presented.codePoints().anyMatch(codePoint -> codePoint >= 0x80);
	}

	/**
	 * 검증한 계정이 그대로이면 발급한 Refresh Token 을 {@code sp_auth} 에 저장한다. {@link #storeTransaction} 안에서 부른다.
	 *
	 * <p><b>계정을 잠금 읽기로 다시 읽어 검증 때와 견준다</b>({@link AccountRepository#findByIdForUpdate}). 비밀번호 해시가
	 * 검증에 쓴 것과 같고 탈퇴하지 않았을 때만 저장한다 — 검증 뒤에 커밋된 비밀번호 변경·재설정은 해시를, 탈퇴는
	 * {@code deleted} 를 바꾼다. 잠금 읽기는 최신 커밋 값을 읽고, 이 트랜잭션이 끝날 때까지 그 행의 다른 쓰기를 기다리게
	 * 한다 — 견준 값이 저장의 커밋까지 그대로다. 잠금은 계정을 잡은 뒤에 {@code refresh_token} 을 잡는다.
	 *
	 * <p>어긋나면 401 {@code AU003} 이다 — 실패 응답과 같은 모양이라 계정의 상태를 드러내지 않는다. 행이 없으면 탈퇴한 계정과
	 * 같이 다룬다 — 검증의 조회({@link #authenticate})와 같다. 예외가 이 트랜잭션을 되돌리므로 저장한 것이 없다. <b>잠금
	 * 카운터에 세지 않는다</b>(2026-11-17 오케스트레이터 결정, 정본 미정) — 비교한 때에는 비밀번호가 맞았으므로 추측이 아니고,
	 * 다음 시도는 바뀐 해시와 비교되어 세진다.
	 *
	 * <p><b>계정당 1행이다</b> (sp-docs/domain-model.md §2.2). 재로그인하면 행이 늘지 않고 값이 교체된다 —
	 * 그것을 최종적으로 보장하는 것은 {@code uk_refresh_account_id} 다 (§2.3).
	 *
	 * <p><b>조건부 UPDATE({@code rotate})를 쓰지 않는다.</b> 정본이 조건부 UPDATE 와 "0행이면
	 * 실패"를 요구하는 대상은 <b>재발급</b>이다 (sp-docs/requirements/member.md §6,
	 * sp-docs/domain-model.md §2.2). 거기서는 저장된 행 자체가 자격증명이므로 행이 사라진 뒤에
	 * 쓰면 탈퇴로 지운 행이 되살아난다. 로그인의 자격증명은 이메일·비밀번호이고 저장된 행에는
	 * 아무 권한도 걸지 않으므로, "옛 행이 있어야 쓸 수 있다"는 조건이 성립할 대상이 없다.
	 *
	 * <p><b>기존 행을 찾아 갱신한다. 지우고 다시 넣지 않는다.</b> 재삽입은 로그인마다
	 * {@code refresh_token.id} 를 AUTO_INCREMENT 로 올리고 인덱스를 흔든다 —
	 * 재로그인 후에도 {@code id} 가 같아야 한다 (sp-docs/plan/phase1.md §4 AU-06).
	 * 영속 상태의 엔티티를 바꾸면 더티 체킹이 커밋 시점에 UPDATE 를 보낸다. <b>그래서 {@link #storeTransaction} 안에서
	 * 부른다</b> — 트랜잭션 밖에서 읽은 행은 준영속이라 바꿔도 저장되지 않는다.
	 *
	 * <p><b>직전 토큰과 회전 시각을 비운다</b>({@link RefreshToken#renew}) — 새 세션이므로 옛 세션의
	 * 토큰이 유예로 새 세션을 얻지 못한다 (sp-docs/requirements/member.md §6.3).
	 *
	 * <p>{@code expires_at} 은 앱 시계 + Refresh Token 만료(14일)다 ({@link #refreshTokenExpiresAt}). 시간대는
	 * 실행 환경이 정한다 (sp-docs/adr/0011).
	 */
	private void storeRefreshToken(Account verified, String refreshToken) {
		Long accountId = verified.getId();
		this.accountRepository.findByIdForUpdate(accountId)
				.filter(Account::isActive)
				.filter(current -> current.getPassword().equals(verified.getPassword()))
				.orElseThrow(AuthService::loginFailed);

		LocalDateTime expiresAt = refreshTokenExpiresAt();

		this.refreshTokenRepository.findByAccountId(accountId).ifPresentOrElse(
				existing -> existing.renew(refreshToken, expiresAt),
				() -> this.refreshTokenRepository.saveAndFlush(RefreshToken.builder()
						.accountId(accountId)
						.token(refreshToken)
						.expiresAt(expiresAt)
						.build()));
	}

	/**
	 * {@code refresh_token.expires_at} 에 넣을 값 — 지금의 앱 시계 + Refresh Token 만료(14일, sp-docs/security.md §1). 로그인의
	 * 저장과 재발급의 회전이 쓴다. 시간대는 실행 환경이 정한다 (sp-docs/adr/0011).
	 *
	 * <p><b>이 값이 Refresh Token 의 만료를 판정한다</b> — 토큰에는 만료가 실려 있지 않다 (sp-docs/requirements/member.md §6.0).
	 * 판정 시각도 같은 앱 시계다({@link #reissue}). 여기서 시스템 시계를 쓰면 만들 때와 판정할 때의 시계가 갈린다.
	 */
	private LocalDateTime refreshTokenExpiresAt() {
		return LocalDateTime.now(this.clock).plus(this.jwtTokenProvider.getRefreshTokenValidity());
	}

	/** {@code AU003} 으로 끝나는 로그인의 경로가 이 예외를 함께 쓴다. 분기마다 만들면 언젠가 메시지가 갈린다. */
	private static BusinessException loginFailed() {
		return new BusinessException(ErrorCode.LOGIN_FAILED);
	}

	/** 잠긴 경로가 같은 예외를 쓴다 — 3) 에서 본 잠금과 4) 의 세기가 알린 잠금이 응답에서 갈리지 않는다. */
	private static BusinessException loginLocked() {
		return new BusinessException(ErrorCode.LOGIN_LOCKED);
	}

	/** 재발급의 거부 경로가 모두 같은 예외를 쓴다. 사유를 구분해 내보내지 않는다. */
	private static BusinessException invalidToken() {
		return new BusinessException(ErrorCode.INVALID_TOKEN);
	}

}
