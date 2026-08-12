package mx.cinvestav.authapi.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * El correo NO se guarda en texto plano: emailHash es un HMAC-SHA256
 * determinístico (sirve como índice único de búsqueda) y emailEncrypted es
 * el valor cifrado con AES-256-GCM (se descifra solo cuando la app necesita
 * enviar un correo o mostrarlo). Ver CryptoService.
 */
@Entity
@Table(name = "users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "email_hash", nullable = false, unique = true, length = 64)
    private String emailHash;

    @Column(name = "email_encrypted", nullable = false, columnDefinition = "TEXT")
    private String emailEncrypted;

    @Column(name = "password_hash", nullable = false)
    private String passwordHash;

    @Column(nullable = false)
    private boolean verified = false;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    protected User() {
        // Requerido por JPA
    }

    public User(String emailHash, String emailEncrypted, String passwordHash) {
        this.emailHash = emailHash;
        this.emailEncrypted = emailEncrypted;
        this.passwordHash = passwordHash;
    }

    public Long getId() {
        return id;
    }

    public String getEmailHash() {
        return emailHash;
    }

    public String getEmailEncrypted() {
        return emailEncrypted;
    }

    public void setEmailEncrypted(String emailEncrypted) {
        this.emailEncrypted = emailEncrypted;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    public boolean isVerified() {
        return verified;
    }

    public void setVerified(boolean verified) {
        this.verified = verified;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
