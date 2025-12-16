package com.werp.sero.security.jwt;

import com.werp.sero.security.dto.CustomUserDetails;
import com.werp.sero.security.dto.JwtToken;
import com.werp.sero.security.service.ClientEmployeeUserDetailsService;
import com.werp.sero.security.service.EmployeeUserDetailsService;
import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

@Slf4j
@Component
public class JwtTokenProvider {
    @Value("${jwt.secret-key}")
    private String secretKeyString;

    @Value("${jwt.access-token-expiration-time}")
    private long ACCESS_TOKEN_EXPIRATION_TIME;

    @Value("${jwt.refresh-token-expiration-time}")
    private long REFRESH_TOKEN_EXPIRATION_TIME;

    private static final String GRANT_TYPE = "Bearer ";

    private SecretKey secretKey;

    private final EmployeeUserDetailsService employeeUserDetailsService;
    private final ClientEmployeeUserDetailsService clientEmployeeUserDetailsService;

    public JwtTokenProvider(EmployeeUserDetailsService employeeUserDetailsService,
                            @Qualifier("clientEmployeeUserDetailsService") ClientEmployeeUserDetailsService clientEmployeeUserDetailsService) {
        this.employeeUserDetailsService = employeeUserDetailsService;
        this.clientEmployeeUserDetailsService = clientEmployeeUserDetailsService;
    }

    @PostConstruct
    public void init() {
        final byte[] keyBytes = Decoders.BASE64.decode(secretKeyString);
        this.secretKey = Keys.hmacShaKeyFor(keyBytes);
    }

    public JwtToken generateAccessToken(final Authentication authentication) {
        final CustomUserDetails customUserDetails = (CustomUserDetails) authentication.getPrincipal();

        final String authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(","));

        final String accessToken = Jwts.builder()
                .subject(customUserDetails.getUsername())
                .claim("auth", authorities)
                .expiration(new Date(System.currentTimeMillis() + ACCESS_TOKEN_EXPIRATION_TIME))
                .signWith(secretKey)
                .compact();

        return new JwtToken(GRANT_TYPE + accessToken, authorities, ACCESS_TOKEN_EXPIRATION_TIME);
    }

    public JwtToken generateRefreshToken(final Authentication authentication) {
        final CustomUserDetails customUserDetails = (CustomUserDetails) authentication.getPrincipal();

        final String refreshToken = Jwts.builder()
                .subject(customUserDetails.getUsername())
                .expiration(new Date(System.currentTimeMillis() + REFRESH_TOKEN_EXPIRATION_TIME))
                .signWith(secretKey)
                .compact();

        return new JwtToken(refreshToken, null, REFRESH_TOKEN_EXPIRATION_TIME);
    }

    public Claims parseClaims(final String token) {
        return Jwts.parser()
                .verifyWith(secretKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public String extractEmail(final String token) {
        return Jwts.parser()
                .verifyWith(secretKey)
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .getSubject();
    }

    public Authentication getAuthentication(final String token) {
        final Claims claims = parseClaims(token);

        final String username = claims.getSubject();

        List<GrantedAuthority> authorities;

        if (claims.get("auth") == null) {
            throw new RuntimeException("권한이 들어있지 않은 토큰입니다.");
        } else {
            authorities =
                    Arrays.stream(claims.get("auth").toString().split(", "))
                            .map(role -> new SimpleGrantedAuthority(role))
                            .collect(Collectors.toList());
        }

        UserDetails userDetails;
        if (claims.get("auth").toString().contains("AC_CLI")) {
            userDetails = clientEmployeeUserDetailsService.loadUserByUsername(username);
        } else {
            userDetails = employeeUserDetailsService.loadUserByUsername(username);
        }


        return new UsernamePasswordAuthenticationToken(userDetails, null, authorities);
    }

    public boolean validateToken(final String accessToken) {
        try {
            parseClaims(accessToken);

            return true;
        } catch (UnsupportedJwtException | MalformedJwtException | IllegalArgumentException e) {
            log.error("Invalid JWT token", e);
        } catch (ExpiredJwtException e) {
            log.error("Expired JWT token", e);
        } catch (SignatureException e) {
            log.error("JWT Signature mismatch", e);
        } catch (JwtException e) {
            log.error("JWT exception", e);
        }

        return false;
    }
}