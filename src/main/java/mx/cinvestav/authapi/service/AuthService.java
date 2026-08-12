package mx.cinvestav.authapi.service;

import mx.cinvestav.authapi.crypto.CryptoService;
import mx.cinvestav.authapi.dto.AuthResponse;
import mx.cinvestav.authapi.dto.LoginRequest;
import mx.cinvestav.authapi.dto.MessageResponse;
import mx.cinvestav.authapi.dto.PendingResponse;
import mx.cinvestav.authapi.dto.RegisterRequest;
import mx.cinvestav.authapi.dto.ResendRequest;
import mx.cinvestav.authapi.dto.VerifyOtpRequest;
import mx.cinvestav.authapi.entity.User;
import mx.cinvestav.authapi.exception.ApiException;
import mx.cinvestav.authapi.repository.UserRepository;
import mx.cinvestav.authapi.security.JwtService;
import mx.cinvestav.authapi.security.RateLimitService;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.regex.Pattern;

@Service
public class AuthService {

    private static final Pattern HAS_LETTER = Pattern.compile(".*[a-zA-Z].*");
    private static final Pattern HAS_DIGIT = Pattern.compile(".*\\d.*");

    private final UserRepository userRepository;
    private final CryptoService cryptoService;
    private final PasswordEncoder passwordEncoder;
    private final OtpService otpService;
    private final JwtService jwtService;
    private final RateLimitService rateLimitService;

    public AuthService(
            UserRepository userRepository,
            CryptoService cryptoService,
            PasswordEncoder passwordEncoder,
            OtpService otpService,
            JwtService jwtService,
            RateLimitService rateLimitService
    ) {
        this.userRepository = userRepository;
        this.cryptoService = cryptoService;
        this.passwordEncoder = passwordEncoder;
        this.otpService = otpService;
        this.jwtService = jwtService;
        this.rateLimitService = rateLimitService;
    }

    @Transactional
    public PendingResponse register(RegisterRequest request) {
        String normalizedEmail = normalize(request.getEmail());
        validatePasswordStrength(request.getPassword());

        String emailHash = cryptoService.hashEmail(normalizedEmail);
        Optional<User> existing = userRepository.findByEmailHash(emailHash);

        User user;
        if (existing.isPresent() && existing.get().isVerified()) {
            throw new ApiException(HttpStatus.CONFLICT, "Ese correo ya tiene una cuenta. Inicia sesión.");
        } else if (existing.isPresent()) {
            // Cuenta a medio registrar: se actualiza la contraseña y se reenvía el código.
            user = existing.get();
            user.setPasswordHash(passwordEncoder.encode(request.getPassword()));
            userRepository.save(user);
        } else {
            user = new User(
                    emailHash,
                    cryptoService.encrypt(normalizedEmail),
                    passwordEncoder.encode(request.getPassword()));
            userRepository.save(user);
        }

        otpService.createAndSend(user, "register", normalizedEmail);

        String pendingToken = jwtService.generatePendingToken(user.getId(), "register");
        return new PendingResponse(pendingToken, "register-verify", "Te enviamos un código de verificación a tu correo.");
    }

    @Transactional
    public MessageResponse verifyRegistration(VerifyOtpRequest request) {
        Long userId = jwtService.requirePendingToken(request.getPendingToken(), "register");
        OtpService.VerifyResult result = otpService.verify(userId, "register", request.getCode());
        if (!result.ok()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, result.message());
        }

        User user = getUserOrThrow(userId);
        user.setVerified(true);
        userRepository.save(user);

        return new MessageResponse("¡Cuenta verificada! Ya puedes iniciar sesión.");
    }

    @Transactional
    public MessageResponse resendRegistration(ResendRequest request) {
        Long userId = jwtService.requirePendingToken(request.getPendingToken(), "register");
        return resendInternal(userId, "register");
    }

    @Transactional
    public PendingResponse login(LoginRequest request) {
        String normalizedEmail = normalize(request.getEmail());
        String emailHash = cryptoService.hashEmail(normalizedEmail);

        if (rateLimitService.isLocked(emailHash)) {
            throw new ApiException(HttpStatus.LOCKED, "Demasiados intentos fallidos. Espera unos minutos e intenta de nuevo.");
        }

        Optional<User> maybeUser = userRepository.findByEmailHash(emailHash);

        if (maybeUser.isEmpty() || !passwordEncoder.matches(request.getPassword(), maybeUser.get().getPasswordHash())) {
            rateLimitService.registerFailure(emailHash);
            // Mensaje genérico a propósito: no revela si el correo existe o no.
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Correo o contraseña incorrectos.");
        }

        rateLimitService.clear(emailHash);
        User user = maybeUser.get();

        if (!user.isVerified()) {
            otpService.createAndSend(user, "register", normalizedEmail);
            String pendingToken = jwtService.generatePendingToken(user.getId(), "register");
            return new PendingResponse(
                    pendingToken, "register-verify",
                    "Primero debes verificar tu correo. Te reenviamos un código.");
        }

        otpService.createAndSend(user, "login", normalizedEmail);
        String pendingToken = jwtService.generatePendingToken(user.getId(), "login");
        return new PendingResponse(pendingToken, "login-verify", "Ingresa el código que enviamos a tu correo.");
    }

    @Transactional
    public AuthResponse verifyLogin(VerifyOtpRequest request) {
        Long userId = jwtService.requirePendingToken(request.getPendingToken(), "login");
        OtpService.VerifyResult result = otpService.verify(userId, "login", request.getCode());
        if (!result.ok()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, result.message());
        }

        String accessToken = jwtService.generateAccessToken(userId);
        return new AuthResponse(accessToken, jwtService.getAccessTtlSeconds());
    }

    @Transactional
    public MessageResponse resendLogin(ResendRequest request) {
        Long userId = jwtService.requirePendingToken(request.getPendingToken(), "login");
        return resendInternal(userId, "login");
    }

    public String getDecryptedEmail(Long userId) {
        return cryptoService.decrypt(getUserOrThrow(userId).getEmailEncrypted());
    }

    private MessageResponse resendInternal(Long userId, String purpose) {
        if (!otpService.canResend(userId, purpose)) {
            long wait = otpService.secondsUntilResendAllowed(userId, purpose);
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "Espera " + Math.max(wait, 1) + "s antes de reenviar.");
        }
        User user = getUserOrThrow(userId);
        String email = cryptoService.decrypt(user.getEmailEncrypted());
        otpService.createAndSend(user, purpose, email);
        return new MessageResponse("Código reenviado.");
    }

    private User getUserOrThrow(Long userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Usuario no encontrado."));
    }

    private String normalize(String email) {
        return email.trim().toLowerCase();
    }

    private void validatePasswordStrength(String password) {
        if (password.length() < 8) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "La contraseña debe tener al menos 8 caracteres.");
        }
        if (!HAS_LETTER.matcher(password).matches()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "La contraseña debe incluir al menos una letra.");
        }
        if (!HAS_DIGIT.matcher(password).matches()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "La contraseña debe incluir al menos un número.");
        }
    }
}
