package com.example.auth.global.error;

import com.example.auth.global.common.ApiResponse;
import com.example.auth.global.common.ErrorResponse;
import com.example.auth.global.ratelimit.RateLimitExceededException;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * 정본: sp-docs/api-contract.md §7 §8, sp-docs/conventions.md §6.
 *
 * <p>서비스별 {@link ErrorCode} 에 의존하므로 복제하지 않는다
 * (sp-docs/conventions.md §7.2).
 *
 * <p>응답 본문에 스택트레이스·SQL·내부 호스트명을 넣지 않는다 (§8.4). 그래서 예외 메시지를
 * 그대로 내보내지 않고 {@code ErrorCode} 의 고정 메시지만 쓴다.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

	private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

	/**
	 * {@link BusinessException} 을 그 코드의 응답으로 바꾼다.
	 *
	 * <p><b>토큰 인증의 거부({@link TokenAuthenticationException})만 그 코드의 챌린지를 {@code WWW-Authenticate} 로
	 * 싣는다</b> (sp-docs/api-contract.md §8.5 의 「{@code WWW-Authenticate}」). 코드로 가르지 않는다 — 재발급이 본문의
	 * Refresh Token 을 거부한 것도 같은 코드의 {@code BusinessException} 이고 그 401 에는 싣지 않는다 (§2.1). 갈래는
	 * 처리기를 늘리지 않고 여기 둔다 — 핸들러 집합은 세 서비스가 같다 (sp-docs/conventions.md §6.1).
	 */
	@ExceptionHandler(BusinessException.class)
	public ResponseEntity<ApiResponse<Void>> handleBusinessException(BusinessException e) {
		ErrorCode errorCode = e.getErrorCode();
		log.warn("business exception: {}", errorCode.getCode());
		ResponseEntity.BodyBuilder response = ResponseEntity.status(errorCode.getStatus());
		if (e instanceof TokenAuthenticationException) {
			errorCode.challenge().ifPresent(challenge -> response.header(HttpHeaders.WWW_AUTHENTICATE, challenge));
		}
		ErrorResponse error = new ErrorResponse(errorCode.getCode(), errorCode.getMessage(), List.of());
		return response.body(ApiResponse.failure(error));
	}

	/** {@code @Valid} 검증 실패. 필드별 메시지를 {@code fieldErrors} 에 담는다. */
	@ExceptionHandler(MethodArgumentNotValidException.class)
	public ResponseEntity<ApiResponse<Void>> handleMethodArgumentNotValid(MethodArgumentNotValidException e) {
		// rejectedValue 는 담지 않는다. 비밀번호가 그대로 응답·로그에 실린다
		// (sp-docs/conventions.md §8, sp-docs/security.md §7).
		List<ErrorResponse.FieldError> fieldErrors = e.getBindingResult().getFieldErrors().stream()
				.map(fieldError -> new ErrorResponse.FieldError(fieldError.getField(), fieldError.getDefaultMessage()))
				.toList();
		log.warn("validation failed: {} field(s)", fieldErrors.size());
		return toResponse(ErrorCode.INVALID_INPUT_VALUE, fieldErrors);
	}

	/**
	 * 본문을 읽을 수 없을 때 — 깨진 JSON, 빈 본문, 타입이 맞지 않는 필드.
	 *
	 * <p><b>클라이언트 오류이므로 400 이다.</b> 이 핸들러가 없으면 마지막 그물에 걸려
	 * 500 {@code C005} 가 되고, 클라이언트가 보낸 잘못된 본문이 서버 장애로 보고된다.
	 */
	@ExceptionHandler(HttpMessageNotReadableException.class)
	public ResponseEntity<ApiResponse<Void>> handleHttpMessageNotReadable(HttpMessageNotReadableException e) {
		// 예외 메시지에 본문 일부(비밀번호일 수 있다)가 들어 있으므로 로그에도 남기지 않는다
		log.warn("request body not readable");
		return toResponse(ErrorCode.INVALID_INPUT_VALUE);
	}

	/**
	 * 메서드 파라미터 검증 실패 — {@code @RequestParam} 에 걸린 제약이 깨졌다
	 * ({@code GET /accounts/check-email} 의 {@code email} 형식·길이).
	 *
	 * <p><b>클라이언트 오류이므로 400 이다.</b> 이 핸들러가 없으면 마지막 그물에 걸려
	 * 500 {@code C005} 가 된다. 본문 검증({@link MethodArgumentNotValidException})과 같은
	 * 형태로 {@code fieldErrors} 를 채운다.
	 */
	@ExceptionHandler(HandlerMethodValidationException.class)
	public ResponseEntity<ApiResponse<Void>> handleHandlerMethodValidation(HandlerMethodValidationException e) {
		// 여기도 rejectedValue 를 담지 않는다 (sp-docs/api-contract.md §7)
		List<ErrorResponse.FieldError> fieldErrors = e.getParameterValidationResults().stream()
				.flatMap(result -> result.getResolvableErrors().stream()
						.map(error -> new ErrorResponse.FieldError(
								result.getMethodParameter().getParameterName(), error.getDefaultMessage())))
				.toList();
		log.warn("parameter validation failed: {} field(s)", fieldErrors.size());
		return toResponse(ErrorCode.INVALID_INPUT_VALUE, fieldErrors);
	}

	/**
	 * 필수 쿼리 파라미터가 빠진 경우 — {@code GET /accounts/check-email} 에 {@code email} 이 없다.
	 *
	 * <p><b>클라이언트 오류이므로 400 이다.</b> 이 핸들러가 없으면 마지막 그물에 걸려
	 * 500 {@code C005} 가 된다. {@code @RequestParam} 을 쓰는 첫 경로가 AU-05 에서 생겼다.
	 */
	@ExceptionHandler(MissingServletRequestParameterException.class)
	public ResponseEntity<ApiResponse<Void>> handleMissingServletRequestParameter(
			MissingServletRequestParameterException e) {
		log.warn("missing request parameter: {}", e.getParameterName());
		return toResponse(ErrorCode.INVALID_INPUT_VALUE);
	}

	@ExceptionHandler(MethodArgumentTypeMismatchException.class)
	public ResponseEntity<ApiResponse<Void>> handleMethodArgumentTypeMismatch(MethodArgumentTypeMismatchException e) {
		log.warn("type mismatch on parameter: {}", e.getName());
		return toResponse(ErrorCode.INVALID_TYPE_VALUE);
	}

	@ExceptionHandler(HttpRequestMethodNotSupportedException.class)
	public ResponseEntity<ApiResponse<Void>> handleHttpRequestMethodNotSupported(
			HttpRequestMethodNotSupportedException e) {
		log.warn("method not allowed: {}", e.getMethod());
		return toResponse(ErrorCode.METHOD_NOT_ALLOWED);
	}

	@ExceptionHandler(NoResourceFoundException.class)
	public ResponseEntity<ApiResponse<Void>> handleNoResourceFound(NoResourceFoundException e) {
		log.warn("no handler for: {}", e.getResourcePath());
		return toResponse(ErrorCode.RESOURCE_NOT_FOUND);
	}

	/**
	 * 요청 본문의 미디어 타입을 읽을 수 없다 — {@code Content-Type} 이 없거나 JSON 이 아니다.
	 *
	 * <p><b>클라이언트 오류이므로 415 다</b> (sp-docs/api-contract.md §8.1). 이 핸들러가 없으면
	 * 마지막 그물에 걸려 <b>500 {@code C005}</b> 가 된다 (실측). 상태 코드보다 로그가 더
	 * 문제다 — 마지막 그물은 {@code log.error} 로 스택트레이스를 남기므로 흔한 클라이언트
	 * 실수가 ERROR 경보를 만들고, 원인이 서버에 있는 500 과 구별되지 않는다.
	 */
	@ExceptionHandler(HttpMediaTypeNotSupportedException.class)
	public ResponseEntity<ApiResponse<Void>> handleHttpMediaTypeNotSupported(HttpMediaTypeNotSupportedException e) {
		log.warn("unsupported media type: {}", e.getContentType());
		return toResponse(ErrorCode.UNSUPPORTED_MEDIA_TYPE);
	}

	/**
	 * {@code Accept} 로 JSON 을 받을 수 없다.
	 *
	 * <p><b>클라이언트 오류이므로 406 이다</b> (sp-docs/api-contract.md §8.1). 위와 같은 이유로
	 * {@code log.error} 를 쓰지 않는다.
	 *
	 * <p><b>응답 본문의 {@code Content-Type} 을 JSON 으로 못박는다.</b> 그러지 않으면 이 응답
	 * 자체가 같은 협상에 걸려 본문 없이 나간다 — 핸들러를 넣기 전의 실측이 그랬다(406, 빈 본문).
	 * {@code Content-Type} 이 정해져 있으면 Spring 이 협상을 건너뛰므로 공통 형식
	 * (sp-docs/api-contract.md §7)으로 코드를 알려 줄 수 있다.
	 */
	@ExceptionHandler(HttpMediaTypeNotAcceptableException.class)
	public ResponseEntity<ApiResponse<Void>> handleHttpMediaTypeNotAcceptable(HttpMediaTypeNotAcceptableException e) {
		log.warn("not acceptable: supported {}", e.getSupportedMediaTypes());
		ErrorCode errorCode = ErrorCode.NOT_ACCEPTABLE;
		ErrorResponse error = new ErrorResponse(errorCode.getCode(), errorCode.getMessage(), List.of());
		return ResponseEntity.status(errorCode.getStatus())
				.contentType(MediaType.APPLICATION_JSON)
				.body(ApiResponse.failure(error));
	}

	/**
	 * multipart 요청이 크기 한도를 넘었다.
	 *
	 * <p><b>413 {@code C008} 이고 {@code fieldErrors} 는 빈 배열이다</b> (sp-docs/conventions.md
	 * §6.1). multipart 를 받지 않는 auth 에도 sp-docs/api-contract.md §8.1 의 {@code C008} 문단이
	 * 이 핸들러를 요구한다 — 이 예외는 컨트롤러를 고르기 전, {@code DispatcherServlet} 이 요청을
	 * multipart 로 해석하는 단계에서 나므로 경로를 가리지 않는다. 이 핸들러가 없을 때 실서버의
	 * 응답은 마지막 그물의 <b>500 {@code C005} 와 ERROR 로그</b>였다 (AU-13 이 넣기 전에 쟀다).
	 *
	 * <p>{@link MultipartException} 의 하위 타입이다. 두 핸들러가 함께 있으면 더 구체적인 이쪽이
	 * 고른다 — 상위 타입만 두면 크기 위반이 {@code C001} 이 된다 (§6.1).
	 */
	@ExceptionHandler(MaxUploadSizeExceededException.class)
	public ResponseEntity<ApiResponse<Void>> handleMaxUploadSizeExceeded(MaxUploadSizeExceededException e) {
		// 원인 메시지에 클라이언트가 붙인 파트 이름이 들어 있으므로 남기지 않는다
		log.warn("multipart size limit exceeded");
		return toResponse(ErrorCode.PAYLOAD_TOO_LARGE);
	}

	/**
	 * multipart 를 해석하지 못했다 — 예: {@code Content-Type} 에 경계 선언이 없거나 본문이 파트
	 * 중간에서 끝났다.
	 *
	 * <p><b>클라이언트 오류이므로 400 {@code C001} 이고 {@code fieldErrors} 는 빈 배열이다</b> —
	 * 바인딩이 일어나지 않았다 (sp-docs/conventions.md §6.1). 크기 위반과 같은 자리에서 나므로
	 * 이 핸들러가 없을 때의 실서버 응답도 같았다 — 마지막 그물의 500 {@code C005} 와 ERROR 로그
	 * (AU-13 이 넣기 전에 쟀다).
	 */
	@ExceptionHandler(MultipartException.class)
	public ResponseEntity<ApiResponse<Void>> handleMultipart(MultipartException e) {
		log.warn("multipart request not parsable");
		return toResponse(ErrorCode.INVALID_INPUT_VALUE);
	}

	/**
	 * 필요한 파트가 없다. <b>400 {@code C001} 이고 {@code fieldErrors} 는 빈 배열이다</b>
	 * (sp-docs/conventions.md §6.1). 같은 절의 multipart 표를 세 서비스가 똑같이 구현한다.
	 */
	@ExceptionHandler(MissingServletRequestPartException.class)
	public ResponseEntity<ApiResponse<Void>> handleMissingServletRequestPart(MissingServletRequestPartException e) {
		log.warn("missing request part: {}", e.getRequestPartName());
		return toResponse(ErrorCode.INVALID_INPUT_VALUE);
	}

	/**
	 * 요청 수 제한을 넘었다. <b>429 {@code C009} 와 {@code Retry-After}(창이 끝날 때까지 남은 초)이고 {@code fieldErrors}
	 * 는 빈 배열이다</b> (sp-docs/security.md §10, sp-docs/api-contract.md §8.1 의 {@code C009} 문단). 헤더가 하나 더 붙어
	 * {@link BusinessException} 의 일반 경로로 보내지 않는다 (sp-docs/conventions.md §6.1). 로그는 다른 클라이언트 오류와
	 * 같은 {@code warn} 이고, 센 키(주소·이메일)는 남기지 않는다.
	 */
	@ExceptionHandler(RateLimitExceededException.class)
	public ResponseEntity<ApiResponse<Void>> handleRateLimitExceeded(RateLimitExceededException e) {
		log.warn("rate limit exceeded: {}", e.getRule().key());
		ErrorCode errorCode = ErrorCode.TOO_MANY_REQUESTS;
		ErrorResponse error = new ErrorResponse(errorCode.getCode(), errorCode.getMessage(), List.of());
		return ResponseEntity.status(errorCode.getStatus())
				.header(HttpHeaders.RETRY_AFTER, Long.toString(e.getRetryAfterSeconds()))
				.body(ApiResponse.failure(error));
	}

	/** 마지막 그물. 여기까지 온 것은 예상하지 못한 예외이므로 서버 로그에만 원인을 남긴다. */
	@ExceptionHandler(Exception.class)
	public ResponseEntity<ApiResponse<Void>> handleException(Exception e) {
		log.error("unhandled exception", e);
		return toResponse(ErrorCode.INTERNAL_SERVER_ERROR);
	}

	private ResponseEntity<ApiResponse<Void>> toResponse(ErrorCode errorCode) {
		return toResponse(errorCode, List.of());
	}

	private ResponseEntity<ApiResponse<Void>> toResponse(
			ErrorCode errorCode, List<ErrorResponse.FieldError> fieldErrors) {
		ErrorResponse error = new ErrorResponse(errorCode.getCode(), errorCode.getMessage(), fieldErrors);
		return ResponseEntity.status(errorCode.getStatus()).body(ApiResponse.failure(error));
	}

}
