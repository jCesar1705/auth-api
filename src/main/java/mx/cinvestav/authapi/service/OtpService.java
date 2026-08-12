package mx.cinvestav.authapi.service;

import mx.cinvestav.authapi.crypto.CryptoService;
import mx.cinvestav.authapi.entity.OtpCode;
import mx.cinvestav.authapi.entity.User;
import mx.cinvestav.authapi.repository.OtpCodeRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Service
public class OtpService {

    private final OtpCodeRepository otpCodeRepository;
    private final CryptoService cryptoService;
    private final EmailService emailService;
    private final SecureRandom secureRandom = new SecureRandom();

    private final int codeLength;
    private final long ttlMinutes;
    private final int maxAttempts;
    private final long resendCooldownSeconds;

    public OtpService(
            OtpCodeRepository otpCodeRepository,
            CryptoService cryptoService,
            EmailService emailService,
            @Value("${app.otp.length}") int codeLength,
            @Value("${app.otp.ttl-minutes}") long ttlMinutes,
            @Value("${app.otp.max-attempts}") int maxAttempts,
            @Value("${app.otp.resend-cooldown-seconds}") long resendCooldownSeconds
    ) {
        this.otpCodeRepository = otpCodeRepository;
        this.cryptoService = cryptoService;
        this.emailService = emailService;
        this.codeLength = codeLength;
        this.ttlMinutes = ttlMinutes;
        this.maxAttempts = maxAttempts;
        this.resendCooldownSeconds = resendCooldownSeconds;
    }

    @Transactional
    public void createAndSend(User user, String purpose, String plaintextEmail) {
        // Invalida cualquier código previo sin usar del mismo propósito.
        List<OtpCode> pending = otpCodeRepository.findByUserIdAndPurposeAndUsedFalse(user.getId(), purpose);
        pending.forEach(otp -> otp.setUsed(true));
        otpCodeRepository.saveAll(pending);

        String code = generateCode();
        OtpCode otpCode = new OtpCode(
                user.getId(),
                cryptoService.hashOtp(code),
                purpose,
                Instant.now().plusSeconds(ttlMinutes * 60),
                maxAttempts
        );
        otpCodeRepository.save(otpCode);

        emailService.sendOtp(plaintextEmail, code, purpose);
    }

    public boolean canResend(Long userId, String purpose) {
        return secondsSinceLastOtp(userId, purpose) >= resendCooldownSeconds;
    }

    public long secondsUntilResendAllowed(Long userId, String purpose) {
        long elapsed = secondsSinceLastOtp(userId, purpose);
        return Math.max(resendCooldownSeconds - elapsed, 0);
    }

    private long secondsSinceLastOtp(Long userId, String purpose) {
        Optional<OtpCode> last = otpCodeRepository.findFirstByUserIdAndPurposeOrderByCreatedAtDesc(userId, purpose);
        if (last.isEmpty()) {
            return resendCooldownSeconds + 1;
        }
        return Instant.now().getEpochSecond() - last.get().getCreatedAt().getEpochSecond();
    }

    public record VerifyResult(boolean ok, String message) {
    }

    @Transactional
    public VerifyResult verify(Long userId, String purpose, String submittedCode) {
        Optional<OtpCode> maybeOtp = otpCodeRepository
                .findFirstByUserIdAndPurposeAndUsedFalseOrderByCreatedAtDesc(userId, purpose);

        if (maybeOtp.isEmpty()) {
            return new VerifyResult(false, "No hay un código pendiente. Solicita uno nuevo.");
        }

        OtpCode otp = maybeOtp.get();

        if (Instant.now().isAfter(otp.getExpiresAt())) {
            otp.setUsed(true);
            otpCodeRepository.save(otp);
            return new VerifyResult(false, "El código expiró. Solicita uno nuevo.");
        }

        if (otp.getAttempts() >= otp.getMaxAttempts()) {
            otp.setUsed(true);
            otpCodeRepository.save(otp);
            return new VerifyResult(false, "Se agotaron los intentos para este código. Solicita uno nuevo.");
        }

        if (!cryptoService.matchesOtp(submittedCode.trim(), otp.getCodeHash())) {
            otp.setAttempts(otp.getAttempts() + 1);
            otpCodeRepository.save(otp);
            int remaining = otp.getMaxAttempts() - otp.getAttempts();
            return new VerifyResult(false, "Código incorrecto. Intentos restantes: " + Math.max(remaining, 0) + ".");
        }

        otp.setUsed(true);
        otpCodeRepository.save(otp);
        return new VerifyResult(true, "Código verificado correctamente.");
    }

    private String generateCode() {
        StringBuilder sb = new StringBuilder(codeLength);
        for (int i = 0; i < codeLength; i++) {
            sb.append(secureRandom.nextInt(10));
        }
        return sb.toString();
    }
}
