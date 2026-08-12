package mx.cinvestav.authapi.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import mx.cinvestav.authapi.exception.ApiException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Date;

/**
 * Dos tipos de token, distinguidos por el claim "type", para evitar
 * ataques de confusión de JWT (usar un token pendiente donde se espera
 * uno de acceso, o viceversa):
 *
 *  - "pending": de corta duración, emitido tras registro o tras validar la
 *    contraseña en login. Lleva además "purpose" ("register" o "login") y
 *    solo sirve para el paso de verificación de OTP correspondiente.
 *  - "access": el token final de sesión, emitido solo tras verificar el
 *    segundo factor. Es el que Sistema Ana y Sistema Yanitzia validan con
 *    la llave pública.
 */
@Service
public class JwtService {

    private final JwtKeyProvider keyProvider;
    private final long pendingTtlMinutes;
    private final long accessTtlMinutes;

    public JwtService(
            JwtKeyProvider keyProvider,
            @Value("${app.jwt.pending-ttl-minutes}") long pendingTtlMinutes,
            @Value("${app.jwt.access-ttl-minutes}") long accessTtlMinutes
    ) {
        this.keyProvider = keyProvider;
        this.pendingTtlMinutes = pendingTtlMinutes;
        this.accessTtlMinutes = accessTtlMinutes;
    }

    public String generatePendingToken(Long userId, String purpose) {
        Instant now = Instant.now();
        Instant expiry = now.plusSeconds(pendingTtlMinutes * 60);
        return Jwts.builder()
                .subject(String.valueOf(userId))
                .claim("type", "pending")
                .claim("purpose", purpose)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(keyProvider.getPrivateKey())
                .compact();
    }

    public String generateAccessToken(Long userId) {
        Instant now = Instant.now();
        Instant expiry = now.plusSeconds(accessTtlMinutes * 60);
        return Jwts.builder()
                .subject(String.valueOf(userId))
                .claim("type", "access")
                .claim("mfa", true)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(keyProvider.getPrivateKey())
                .compact();
    }

    public long getAccessTtlSeconds() {
        return accessTtlMinutes * 60;
    }

    /** Verifica firma y expiración de cualquier token emitido por este servicio. */
    public Claims parse(String token) {
        try {
            return Jwts.parser()
                    .verifyWith(keyProvider.getPublicKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
        } catch (ExpiredJwtException e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "El token expiró.");
        } catch (JwtException | IllegalArgumentException e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Token inválido.");
        }
    }

    /** Exige que el token sea "pending" con el propósito esperado; devuelve el userId. */
    public Long requirePendingToken(String token, String expectedPurpose) {
        Claims claims = parse(token);
        String type = claims.get("type", String.class);
        String purpose = claims.get("purpose", String.class);
        if (!"pending".equals(type) || !expectedPurpose.equals(purpose)) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Token no válido para esta operación.");
        }
        return Long.valueOf(claims.getSubject());
    }
}
