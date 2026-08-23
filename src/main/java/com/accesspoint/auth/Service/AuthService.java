package com.accesspoint.auth.Service;

import com.accesspoint.auth.jwt.JwtService;
import com.accesspoint.auth.userDetails.CustomUserDetails;
import com.accesspoint.dto.request.*;
import com.accesspoint.dto.response.UserResponseDto;
import com.accesspoint.entity.AuthProvider;
import com.accesspoint.entity.RefreshToken;
import com.accesspoint.entity.Role;
import com.accesspoint.entity.User;
import com.accesspoint.exception.EmailNotVerifiedException;
import com.accesspoint.exception.EmailSendException;
import com.accesspoint.exception.TokenRefreshException;
import com.accesspoint.mapper.UserMapper;
import com.accesspoint.repo.RefreshTokenRepo;
import com.accesspoint.repo.UserRepo;
import io.jsonwebtoken.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import javax.security.auth.login.AccountLockedException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

@Service
@Slf4j
@RequiredArgsConstructor
public class AuthService {

    private final UserRepo userRepo;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final OtpService otpService;
    private final EmailService emailService;
    private final RefreshTokenRepo refreshTokenRepo;
    private final UserMapper userMapper;
    private final CookieService  cookieService;

    @Value("${security.lockout.max-failed-attempts}")
    private int maxFailedAttempts;

    @Value("${security.lockout.lock-duration-minutes}")
    private int lockDurationMinutes;

    private static final long VERIFY_OTP_TTL_SECONDS = 5 * 60;   // 5 minutes
    private static final long RESET_OTP_TTL_SECONDS = 10 * 60;   // 10 minutes

    @Transactional
    public UserResponseDto register(RegisterRequestDto request){
        if(userRepo.existsByEmail(request.getEmail())){
            throw new UsernameNotFoundException("Email Already Exists");
        }
        if(userRepo.existsByPhoneNumber(request.getPhoneNumber())){
            throw new UsernameNotFoundException("Phone Number Already Exists");
        }
        // generate Otp
        String otp = otpService.generateOtp();

        User user = User.builder()
                .fullName(request.getFullName())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .phoneNumber(request.getPhoneNumber())
                .role(Role.ROLE_USER)
                .authProvider(AuthProvider.LOCAL)
                .isVerified(false) // wire up your OTP-verification flow to flip this to true
                .isEnable(true)
                // after otp create
                .verifyOtp(otp)
                .verifyOtpExpiredAt(Instant.now().plusSeconds(VERIFY_OTP_TTL_SECONDS))
                .build();


        user = userRepo.save(user);
//        emailService.sendOtp(savedUser.getEmail(),otp, "Verify Your Account", "Your verification code is : ");
        log.info("New user registeres : {}", user.getUserId());

        try {
            emailService.sendVerifyOtpToEmail(user.getEmail(), otp);
        } catch (Exception e) {
            // Registration itself must still succeed even if the verification email fails to
            // send (e.g. transient SMTP outage) — the user can always request a fresh OTP via
            // /send-verify-otp. We log loudly here because a persistent failure here means new
            // users are silently unable to ever get verified, which is worth alerting on.
            log.error("Failed to send verification OTP to {} right after registration", user.getUserId(), e);
        }

        return userMapper.toResponseDto(user);
    }

//    @Transactional
//    public void verifyAccount(VerifyOtpRequestDto request) throws Exception {
//        User user = userRepo.findByEmail(request.getEmail())
//                .orElseThrow(() -> new UsernameNotFoundException("Email Not Found"));
////                .orElseThrow(() -> new ResourceNotFound("User not found"));
//
//        if(!otpService.isOtpValid(request.getOtp(),user.getVerifyOtp(),user.getVerifyOtpExpiredAt())){
//            throw new Exception("Invalid Otp");
////            throw new InvalidOtpException("Invalid OTP");
//        }
//
//        user.setIsVerified(true);
//        user.setEnable(true);
//        user.setVerifyOtp(null);
//        user.setVerifyOtpExpiredAt(null);
//        userRepo.save(user);
//
//    }

    public AuthResult login(LoginRequestDto request) throws AccountLockedException {
        User user = userRepo.findByEmail(request.getEmail())
                .orElseThrow(() -> new BadCredentialsException("Invalid Email or Password"));

        if(user.isCurrentlyLocked()){
            throw new AccountLockedException("Account is temporarily locked due to too many failed login attempts. Try again later.");
        }

        if(user.getAuthProvider() != AuthProvider.LOCAL){
            // Explicit, helpful message instead of a confusing generic "bad credentials"
            // when someone registered via Google tries to type a password that doesn't exist.
            throw new BadCredentialsException("This account uses "+user.getAuthProvider()+" sign-in");
        }
        try{
            authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(
                    request.getEmail(),
                    request.getPassword()
            ));

        }catch(BadCredentialsException e){
            registerFailedLoginAttempt(user);
            throw e;
        }
//        Authentication authentication = authenticationManager.authenticate(
//                new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword())
//        );

//        CustomUserDetails customUserDetails = (CustomUserDetails) authentication.getPrincipal();
//
//        User user = customUserDetails.getUser();
//        if(!user.isVerified()){
//            throw new IllegalStateException("Plese verify your email before login");
//        }


        // FIX: there was previously NO check anywhere in the login path for isVerified — meaning
        // an unverified account (isVerified=false) could fully authenticate and use the API,
        // making the entire email-verification feature purely cosmetic. Checked only AFTER a
        // successful password check, deliberately, so a wrong-password guess never leaks whether
        // an account is verified.
        if(!Boolean.TRUE.equals(user.getIsVerified())){
            throw new EmailNotVerifiedException(
                    "Please verify your email before logging in. Request a new code via /send-verify-otp if needed."
            );
        }

        // successfully login -> clear any prior failed-attempt counter
        if(user.getFailedLoginAttempts() > 0 || user.getLockUntil() != null){
            user.setFailedLoginAttempts(0);
            user.setLockUntil(null);
        }
        return buildAuthResult(user);
    }

    @Transactional
    public AuthResult buildAuthResult(User user){
        CustomUserDetails userDetails = new CustomUserDetails(user);

        String accessToken = jwtService.generateAccessToken(userDetails);

        Instant now = Instant.now();
        Instant expiredAt = now.plusSeconds(jwtService.getRefreshTokenTtlSeconds());

        // IMPORTANT: do NOT set the id manually here. RefreshToken.id is
        // @GeneratedValue(strategy = GenerationType.UUID) — if we assigned a UUID
        // before calling save(), Spring Data JPA's isNew() check (id == null?)
        // woul d see a non-null id and call merge() instead of persist() on every
        // single insert, which works but silently does an extra SELECT each time.
        // Instead: let Hibernate generate the id, then use the GENERATED id as
        // the JWT's "jti" claim, so the two can never drift out of sync.
        RefreshToken refreshTokenEntity = RefreshToken.builder()
                .user(user)
                .createdAt(now)
                .expiresAt(expiredAt)
                .revoked(false)
                .build();

        refreshTokenEntity = refreshTokenRepo.save(refreshTokenEntity);

        String refreshToken = jwtService.generateRefreshToken(userDetails, refreshTokenEntity.getId(), expiredAt);

        TokenPair tokens = new TokenPair(accessToken, refreshToken,jwtService.getRefreshTokenTtlSeconds());
        return new AuthResult(tokens, userMapper.toResponseDto(user));
    }

    private void registerFailedLoginAttempt(User user){
        user.setFailedLoginAttempts(user.getFailedLoginAttempts() + 1);
        if(user.getFailedLoginAttempts() >= maxFailedAttempts) {
            user.setLockUntil(Instant.now().plus(lockDurationMinutes, ChronoUnit.MINUTES));
            log.warn("User {} locked out after login attempts", user.getUserId(), user.getFailedLoginAttempts());
        }
        userRepo.save(user);
    }

    // refresh (with rotation + reuse detection)

    @Transactional
    public AuthResult refreshToken(String suppliedToken){
        if(suppliedToken == null || suppliedToken.isBlank()){
            throw new TokenRefreshException("Refresh Token is Missing");
        }
        String refreshToken = suppliedToken.trim();

        // The JSON body should contain only the JWT.
        // This also protects against clients accidentally sending "Bearer ".
        if (refreshToken.startsWith("Bearer ")) {
            refreshToken = refreshToken.substring(7).trim();
        }

        Claims claims;
//        try{
//            claims = jwtService.parseAndValidateRefreshToken(refreshToken);
//        }catch (JwtException e){
//            log.error("JWT validation failed", e);
//            throw new TokenRefreshException("Invalid Refresh Token");
//        }

        try {
            claims = jwtService.parseAndValidateRefreshToken(refreshToken);

        } catch (ExpiredJwtException exception) {
            log.warn("Expired refresh token: {}", exception.getMessage());
            throw new TokenRefreshException("Refresh token has expired");

        } catch (io.jsonwebtoken.security.SignatureException exception) {
            log.warn("Invalid refresh-token signature: {}", exception.getMessage());
            throw new TokenRefreshException("Invalid refresh token");

        } catch (MalformedJwtException exception) {
            log.warn("Malformed refresh token: {}", exception.getMessage());
            throw new TokenRefreshException("Malformed refresh token");

        } catch (UnsupportedJwtException exception) {
            log.warn("Unsupported refresh token: {}", exception.getMessage());
            throw new TokenRefreshException("Unsupported refresh token");

        } catch (JwtException | IllegalArgumentException exception) {
            log.warn(
                    "Refresh-token validation failed. Type: {}, reason: {}",
                    exception.getClass().getSimpleName(),
                    exception.getMessage()
            );

            throw new TokenRefreshException("Invalid refresh token");
        }

//        UUID jti = jwtService.extractJti(claims);
        UUID jti;
        try {
            jti = jwtService.extractJti(claims);
        } catch (IllegalArgumentException | NullPointerException exception) {
            throw new TokenRefreshException(
                    "Refresh token does not contain a valid token ID"
            );
        }
        String email = jwtService.extractEmail(claims);

        if (email == null || email.isBlank()) {
            throw new TokenRefreshException(
                    "Refresh token does not contain a valid subject"
            );
        }
        RefreshToken storedToken = refreshTokenRepo.findById(jti)
                .orElseThrow(() -> new TokenRefreshException("Refresh Token not found"));

        User user = userRepo.findByEmail(email)
                .orElseThrow(() -> new TokenRefreshException("User for this refresh token no longer exists"));

        if(!storedToken.getUser().getId().equals(user.getId())){
            throw new TokenRefreshException("Refresh token does not belong to this user");
        }

        if(storedToken.isRevoked()){
            // This exact token was already used once before (rotation already happened)
            // or was explicitly revoked (e.g. logout). Reuse of a rotated token is a
            // strong signal of theft -> nuke every active session for this user.
            log.warn("Refresh token reuse detected for user {} — revoking all sessions", user.getUserId());

            refreshTokenRepo.revokeAllActiveTokensForUser(user);
            throw new TokenRefreshException("Refresh token reuse detected for user " + user.getUserId() +" All sessions have been revoked; please log in again.");
        }

        if(storedToken.isExpired()){
            storedToken.setRevoked(true);
            refreshTokenRepo.save(storedToken);
            throw new TokenRefreshException("Refresh token expired");
        }

        // Rotate : revoke the old token, mint a brand new one
        storedToken.setRevoked(true);
        AuthResult result = buildAuthResult(user); // creates + persists the new RefreshToken row
        storedToken.setReplacedByTokenId(extractNewTokenId(result));
        refreshTokenRepo.save(storedToken);

        return result;
    }

    private UUID extractNewTokenId (AuthResult result){
        // The new refresh JWT's "jti" claim is the new RefreshToken row's id.
        Claims claims = jwtService.parseAndValidateRefreshToken(result.tokens().refreshToken());
        return jwtService.extractJti(claims);
    }

    @Transactional
    public void logout(String refreshToken){
        if(refreshToken == null || refreshToken.isBlank()){
            return;
        }
        try{
            Claims claims = jwtService.parseAndValidateRefreshToken(refreshToken);
            UUID jti = jwtService.extractJti(claims);
            refreshTokenRepo.findById(jti).ifPresent(rt -> {
                rt.setRevoked(true);
                refreshTokenRepo.save(rt);
            });
        }catch (JwtException e){
            // Token was already invalid/expired -> nothing meaningful to revoke. Not an error.
            log.debug("Logout called with an already-invalid refresh token: {}", e.getMessage());
        }
    }

    @Transactional
    public void initiatePasswordReset(ForgotPasswordRequestDto request){
        userRepo.findByEmail(request.getEmail()).ifPresent(user -> {
            String otp = otpService.generateOtp();
            user.setResetOtp(otp);
            user.setResetOtpExpiredAt(Instant.now().plusSeconds(600));
            userRepo.save(user);
            emailService.sendResetOtpToEmail(user.getEmail(),otp);
        });
    }

//    @Transactional
//    public void resetPassword(ResetPasswordRequestDto request){
//        User user = userRepo.findByEmail(request.getEmail()).orElseThrow(() -> new UsernameNotFoundException("Email not found"));
//
//        if(!otpService.isOtpValid(request.getOtp(),user.getResetOtp(),user.getResetOtpExpiredAt())){
//            throw new IllegalStateException("Invalid Otp");
//        }
//
//        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
//        user.setResetOtp(null);
//        user.setResetOtpExpiredAt(null);
//        user.setFailedLoginAttempts(0);
//        user.setLockUntil(null);
//        userRepo.save(user);
//    }

    @Transactional
    public void sendOtp(VerifyEmailRequestDto request){
        User existingUser = userRepo.findByEmail(request.getEmail()).orElseThrow(() -> new UsernameNotFoundException("Email not found"));

        if(Boolean.TRUE.equals(existingUser.getIsVerified())){
            return;
        }

        // generate 6 digit otp
        String otp = otpService.generateOtp();

        // calculate expiration (up to 5 minutes)
        Instant expirationTime = Instant.now().plusSeconds(VERIFY_OTP_TTL_SECONDS);

        // update the user
        existingUser.setVerifyOtp(otp);
        existingUser.setVerifyOtpExpiredAt(expirationTime);

        // save
        userRepo.save(existingUser);

        try{
            emailService.sendVerifyOtpToEmail(request.getEmail(),otp);
        }catch (Exception e){
            throw new EmailSendException("Unable to send verification email at this time", e);
        }
    }

    @Transactional
    public void verifyOtp(VerifyOtpRequestDto request){

        User existingUser = userRepo.findByEmail(request.getEmail()).orElseThrow(() -> new UsernameNotFoundException("Email not found"));

//        if(existingUser.getVerifyOtp() == null || !existingUser.getVerifyOtp().equals(request.getOtp())) {
//            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid OTP");
//        }
//
//        if(Instant.now().isBefore(existingUser.getVerifyOtpExpiredAt())){
//            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "OTP expired");
//        }

        if(!otpService.isOtpValid(request.getOtp(), existingUser.getVerifyOtp(), existingUser.getVerifyOtpExpiredAt())){
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired OTP");
        }

        existingUser.setIsVerified(true);
        existingUser.setVerifyOtp(null);
        existingUser.setVerifyOtpExpiredAt(null);
        userRepo.save(existingUser);

    }

    @Transactional
    public void sendResetOtpToEmail(ForgotPasswordRequestDto request){
        userRepo.findByEmail(request.getEmail()).ifPresent(existingUser -> {
            // generate otp
            String otp = otpService.generateOtp();

            // calculate expiratiuon time (10 minutes)
            Instant expirationTime = Instant.now().plusSeconds( 10*60);

            // update user
            existingUser.setResetOtp(otp);
            existingUser.setResetOtpExpiredAt(expirationTime);

            // save the user
            userRepo.save(existingUser);

            try{
                emailService.sendResetOtpToEmail(request.getEmail(), otp);
            }catch (Exception e){
                throw new RuntimeException("Unable to sent otp!");
            }
        });
    }

    @Transactional
    public void resetPassword(ResetPasswordRequestDto request){
        User existingUser = userRepo.findByEmail(request.getEmail()).orElseThrow(() -> new UsernameNotFoundException("Email not found"));
//        if(existingUser.getResetOtp() == null || !existingUser.getResetOtp().equals(request.getOtp())){
//            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid OTP");
//        }
//
//        if(Instant.now().isBefore(existingUser.getResetOtpExpiredAt())){
//            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "OTP expired");
//        }

        if(!otpService.isOtpValid(request.getOtp(), existingUser.getResetOtp(), existingUser.getResetOtpExpiredAt())){
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired OTP");
        }

        existingUser.setPassword(passwordEncoder.encode(request.getNewPassword()));
        existingUser.setResetOtp(null);
        existingUser.setResetOtpExpiredAt(null);
        existingUser.setFailedLoginAttempts(0);
        existingUser.setLockUntil(null);

        userRepo.save(existingUser);

        // FIX: this call was MISSING entirely. Without it, a refresh token stolen before the
        // password reset (e.g. because the account WAS compromised, which is often exactly why
        // someone resets their password) remains valid and can keep minting new access tokens
        // after the reset. Resetting a password must invalidate every existing session.
        refreshTokenRepo.revokeAllActiveTokensForUser(existingUser);

    }





}
