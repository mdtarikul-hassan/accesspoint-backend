package com.accesspoint.auth.jwt;

import com.accesspoint.auth.userDetails.CustomUserDetails;
import com.accesspoint.auth.userDetails.CustomUserDetailsService;
import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

@Component
@Slf4j
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final CustomUserDetailsService userDetailsService;
    private final JwtService jwtService;

    private static final String AUTH_HEADER = HttpHeaders.AUTHORIZATION;
    private static final String BEARER_PREFIX = "Bearer ";

    private static final List<String> PUBLIC_PATHS = List.of(
            "/api/v1/auth/register",
            "/api/v1/auth/login",
            "/api/v1/auth/refresh-token",
            "/api/v1/auth/logout",
            "/api/v1/auth/send-verify-otp",
            "/api/v1/auth/verify-account",
            "/api/v1/auth/send-reset-otp",
            "/api/v1/auth/reset-password",
            "/oauth2/",
            "/login/oauth2/"
    );

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getServletPath();
        return PUBLIC_PATHS.stream().anyMatch(path::startsWith);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        if (SecurityContextHolder.getContext().getAuthentication() != null) {
            filterChain.doFilter(request, response);
            return;
        }

        // Read the Authorization header.
        String authHeader = request.getHeader(AUTH_HEADER);

        // Continue anonymously when no Bearer token exists.
        if(authHeader == null || !authHeader.startsWith(BEARER_PREFIX)) {
            filterChain.doFilter(request, response);
            return;
        }

        // Remove the Bearer prefix.
        String token = authHeader.substring(BEARER_PREFIX.length());

        if (token.isBlank()) {
            filterChain.doFilter(request, response);
            return;
        }

        try{
            /*
             * This method must validate:
             * - Signature
             * - Expiration
             * - Issuer
             * - Audience, when configured
             * - Token type = access
             */
            // Parse exactly once.
            Claims claims = jwtService.parseAndValidateAccessToken(token);
            // Read the subject from already trusted claims.
            String email = jwtService.extractEmail(claims);

            if(email != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                // Load current account status and authorities.
                CustomUserDetails userDetails = (CustomUserDetails) userDetailsService.loadUserByUsername(email);

                // Create authenticated Spring Security authentication.
                var authToken = new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));


                // Create a fresh SecurityContext.
                SecurityContext context = SecurityContextHolder.createEmptyContext();

                // Store authentication in the context.
                context.setAuthentication(authToken);

                // Make authentication available during this request.
                SecurityContextHolder.setContext(context);

            }
        }catch(Exception ex){
            log.debug("Reject access token on {} : {}", request.getRequestURI(), ex.getMessage());
            SecurityContextHolder.clearContext();
        }

        filterChain.doFilter(request, response);

    }

//    private void validateCurrentAccountState(Claims claims, CustomUserDetails userDetails){
//        var user = userDetails.getUser();
//
//        if(!userDetails.isEnabled()
//            || !userDetails.isAccountNonLocked()
//            || !userDetails.isCredentialsNonExpired()
//            || !userDetails.isAccountNonExpired()){
//            throw new JwtException("Account is not allowed to authenticate");
//        }
//        if(!user.getUserId().equals(jwtService.extractUserId(claims))) {
//            throw new JwtException("Token user does not match the current account");
//        }
//
//
//    }
}

//@Component
//@Slf4j
//@RequiredArgsConstructor
//public class JwtAuthenticationFilter extends OncePerRequestFilter {
//
//    private static final String BEARER_PREFIX = "Bearer ";
//
//    private final CustomUserDetailsService userDetailsService;
//    private final JwtService jwtService;
//    private final RefreshTokenRepo refreshTokenRepo;
//
//    @Override
//    protected void doFilterInternal(
//            HttpServletRequest request,
//            HttpServletResponse response,
//            FilterChain filterChain
//    ) throws ServletException, IOException {
//
//        /*
//         * Do not overwrite authentication established by another
//         * authentication mechanism.
//         */
//        if (SecurityContextHolder.getContext().getAuthentication() != null) {
//            filterChain.doFilter(request, response);
//            return;
//        }
//
//        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
//
//        /*
//         * No access token means that the request continues anonymously.
//         * SecurityConfig decides whether the endpoint permits anonymous access.
//         */
//        if (authHeader == null || !authHeader.startsWith(BEARER_PREFIX)) {
//            filterChain.doFilter(request, response);
//            return;
//        }
//
//        String accessToken = authHeader
//                .substring(BEARER_PREFIX.length())
//                .trim();
//
//        if (accessToken.isBlank()) {
//            filterChain.doFilter(request, response);
//            return;
//        }
//
//        try {
//            /*
//             * This method must validate:
//             * - Signature
//             * - Expiration
//             * - Issuer
//             * - Audience, when configured
//             * - Token type = access
//             */
//            Claims claims =
//                    jwtService.parseAndValidateAccessToken(accessToken);
//
//            String email = jwtService.extractEmail(claims);
//            String tokenUserId = jwtService.extractUserId(claims);
//            long tokenVersion = jwtService.extractTokenVersion(claims);
//            UUID familyId = jwtService.extractFamilyId(claims);
//
//            validateRequiredClaims(
//                    email,
//                    tokenUserId,
//                    familyId
//            );
//
//            /*
//             * Reload the current account so role, lock and account-status
//             * changes are applied immediately.
//             */
//            CustomUserDetails userDetails =
//                    (CustomUserDetails) userDetailsService
//                            .loadUserByUsername(email);
//
//            enforceAccountStatus(userDetails);
//
//            /*
//             * Bind the access token to the exact database account.
//             *
//             * Converting to String avoids UUID-versus-String comparison
//             * problems. Returning UUID from JwtService would be even better.
//             */
//            Object currentUserId =
//                    userDetails.getUser().getUserId();
//
//            if (currentUserId == null ||
//                    !currentUserId.toString().equals(tokenUserId)) {
//
//                throw new BadCredentialsException(
//                        "Token does not belong to the current account"
//                );
//            }
//
//            /*
//             * Invalidates all previously issued access tokens after:
//             * - Password change
//             * - Security reset
//             * - Logout from all devices
//             * - Account compromise response
//             */
//            if (userDetails.getUser().getTokenVersion()
//                    != tokenVersion) {
//
//                throw new CredentialsExpiredException(
//                        "Access token has been invalidated"
//                );
//            }
//
//            /*
//             * Verify that this particular login/session family remains active.
//             * This allows logout from one device without logging out every
//             * other device.
//             */
//            boolean activeSession =
//                    refreshTokenRepo
//                            .existsByFamilyIdAndRevokedFalseAndExpiresAtAfter(
//                                    familyId,
//                                    Instant.now()
//                            );
//
//            if (!activeSession) {
//                throw new CredentialsExpiredException(
//                        "Authentication session is no longer active"
//                );
//            }
//
//            var authentication =
//                    new UsernamePasswordAuthenticationToken(
//                            userDetails,
//                            null,
//                            userDetails.getAuthorities()
//                    );
//
//            authentication.setDetails(
//                    new WebAuthenticationDetailsSource()
//                            .buildDetails(request)
//            );
//
//            SecurityContext context =
//                    SecurityContextHolder.createEmptyContext();
//
//            context.setAuthentication(authentication);
//            SecurityContextHolder.setContext(context);
//
//        } catch (JwtException |
//                 AuthenticationException |
//                 IllegalArgumentException |
//                 ClassCastException exception) {
//
//            log.debug(
//                    "Rejected access token on {}: {}",
//                    request.getRequestURI(),
//                    exception.getClass().getSimpleName()
//            );
//
//            SecurityContextHolder.clearContext();
//        }
//
//        filterChain.doFilter(request, response);
//    }
//
//    private void validateRequiredClaims(
//            String email,
//            String userId,
//            UUID familyId
//    ) {
//
//        if (email == null || email.isBlank()) {
//            throw new BadCredentialsException(
//                    "Access token email is missing"
//            );
//        }
//
//        if (userId == null || userId.isBlank()) {
//            throw new BadCredentialsException(
//                    "Access token user ID is missing"
//            );
//        }
//
//        if (familyId == null) {
//            throw new BadCredentialsException(
//                    "Access token session family is missing"
//            );
//        }
//    }
//
//    private void enforceAccountStatus(
//            CustomUserDetails userDetails
//    ) {
//
//        if (!userDetails.isAccountNonLocked()) {
//            throw new LockedException(
//                    "Account is locked"
//            );
//        }
//
//        if (!userDetails.isEnabled()) {
//            throw new DisabledException(
//                    "Account is disabled"
//            );
//        }
//
//        if (!userDetails.isAccountNonExpired()) {
//            throw new AccountExpiredException(
//                    "Account has expired"
//            );
//        }
//
//        if (!userDetails.isCredentialsNonExpired()) {
//            throw new CredentialsExpiredException(
//                    "Account credentials have expired"
//            );
//        }
//    }
//}
