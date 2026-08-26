package com.accesspoint.auth.controller;

import com.accesspoint.auth.Service.AuthResult;
import com.accesspoint.auth.Service.AuthService;
import com.accesspoint.auth.Service.CookieService;
import com.accesspoint.dto.request.*;
import com.accesspoint.dto.response.JwtResponseDto;
import com.accesspoint.dto.response.UserResponseDto;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.CurrentSecurityContext;
import org.springframework.web.bind.annotation.*;

import javax.security.auth.login.AccountLockedException;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final CookieService cookieService;


    @PostMapping("/register")
    public ResponseEntity<UserResponseDto> register(@Valid @RequestBody RegisterRequestDto request){
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request));
    }

    @PostMapping("/login")
    public ResponseEntity<JwtResponseDto> login(@Valid @RequestBody LoginRequestDto request, HttpServletResponse response) throws AccountLockedException {
        AuthResult result = authService.login(request);
        return respondWithTokens(result, response);
    }

    @GetMapping("/is-authenticated")
    public ResponseEntity<Boolean> isAuthenticated(@CurrentSecurityContext(expression = "authentication?.name") String email){
        return ResponseEntity.ok(email != null);
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<JwtResponseDto> refreshToken(@RequestBody(required = false) RefreshTokenRequestDto body,
                                                       HttpServletRequest request,
                                                       HttpServletResponse response) {
        // Prefer the HttpOnly cookie (browser clients). Fall back to the request
        // body only for non-browser clients that cannot rely on cookies.

        String refreshTokenJwt = cookieService.readRefreshTokenCookie(request)
                .orElseGet(() -> body != null ? body.getRefreshToken() : null);

        AuthResult result = authService.refreshToken(refreshTokenJwt);

        return respondWithTokens(result, response);
    }

    @PostMapping("/send-reset-otp")
    public ResponseEntity<Void> sendResetOtp(@Valid @RequestBody ForgotPasswordRequestDto request){
        authService.sendResetOtpToEmail(request);
        return ResponseEntity.ok().build();

    }

    @PostMapping("/reset-password")
    public ResponseEntity<Void> resetPassword(@Valid @RequestBody ResetPasswordRequestDto request){
        authService.resetPassword(request);
        return ResponseEntity.ok().build();

    }

    @PostMapping("/send-verify-otp")
    public ResponseEntity<Void> sendVerifyOtp(@Valid @RequestBody VerifyEmailRequestDto request){
        authService.sendOtp(request);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/verify-account")
    public ResponseEntity<Void> verifyAccount(@Valid @RequestBody VerifyOtpRequestDto request) throws Exception {
        authService.verifyOtp(request);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request, HttpServletResponse response) {
        cookieService.readRefreshTokenCookie(request).ifPresent(authService::logout);
        cookieService.clearRefreshTokenCookie(response);
        return ResponseEntity.noContent().build();
    }

    private ResponseEntity<JwtResponseDto> respondWithTokens(AuthResult result, HttpServletResponse response){
        cookieService.attachRefreshTokenCookie(
                response, result.tokens().refreshToken(), result.tokens().refreshTokenTtlSeconds()
        );
        JwtResponseDto body = JwtResponseDto.builder()
                .accessToken(result.tokens().accessToken())
                // Deliberately left null: the refresh token travels ONLY via the
                // HttpOnly cookie above, never in a JSON body a script could read.
                .refreshToken(null)
//                .refreshToken(result.tokens().refreshToken())
                .user(result.user())
                .build();

        return ResponseEntity.ok(body);
    }



}
