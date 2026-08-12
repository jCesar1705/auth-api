package mx.cinvestav.authapi.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Bloqueo temporal tras varios intentos fallidos de contraseña.
 * Nota: contador en memoria, pensado para el alcance de este proyecto. En
 * producción con varias instancias del servidor debería vivir en Redis o
 * en la base de datos para que sobreviva reinicios y sea compartido.
 */
@Service
public class RateLimitService {

    private final Map<String, List<Instant>> failedAttempts = new ConcurrentHashMap<>();
    private final int maxAttempts;
    private final long windowMinutes;

    public RateLimitService(
            @Value("${app.login.max-failed-attempts}") int maxAttempts,
            @Value("${app.login.lockout-window-minutes}") long windowMinutes
    ) {
        this.maxAttempts = maxAttempts;
        this.windowMinutes = windowMinutes;
    }

    public void registerFailure(String emailHash) {
        List<Instant> attempts = failedAttempts.computeIfAbsent(emailHash, k -> new CopyOnWriteArrayList<>());
        attempts.add(Instant.now());
        pruneOld(attempts);
    }

    public boolean isLocked(String emailHash) {
        List<Instant> attempts = failedAttempts.get(emailHash);
        if (attempts == null) {
            return false;
        }
        pruneOld(attempts);
        return attempts.size() >= maxAttempts;
    }

    public void clear(String emailHash) {
        failedAttempts.remove(emailHash);
    }

    private void pruneOld(List<Instant> attempts) {
        Instant cutoff = Instant.now().minusSeconds(windowMinutes * 60);
        attempts.removeIf(instant -> instant.isBefore(cutoff));
    }
}
