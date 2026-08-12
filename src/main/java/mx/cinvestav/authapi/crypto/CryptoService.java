package mx.cinvestav.authapi.crypto;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Cifrado de datos en reposo (AES-256-GCM) y hashing determinístico
 * (HMAC-SHA256) para el correo e índices de búsqueda / OTP.
 *
 * Por qué dos mecanismos distintos:
 *  - El correo se CIFRA (AES-256-GCM) porque la app necesita poder leerlo de
 *    vuelta (para enviar correos). Cifrado = reversible con la llave correcta.
 *  - El código OTP y el índice de búsqueda del correo se HASHEAN (HMAC-SHA256)
 *    porque nunca necesitamos recuperarlos en texto plano, solo comparar.
 */
@Component
public class CryptoService {

    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private final SecretKeySpec aesKey;
    private final byte[] hmacKeyBytes;
    private final byte[] otpPepperBytes;
    private final SecureRandom secureRandom = new SecureRandom();

    public CryptoService(
            @Value("${app.security.aes-key}") String aesKeyBase64,
            @Value("${app.security.email-hmac-key}") String hmacKeyBase64,
            @Value("${app.security.otp-pepper}") String otpPepper
    ) {
        if (aesKeyBase64 == null || aesKeyBase64.isBlank()) {
            throw new IllegalStateException(
                    "APP_AES_KEY no está configurada. Genera una con: openssl rand -base64 32");
        }
        if (hmacKeyBase64 == null || hmacKeyBase64.isBlank()) {
            throw new IllegalStateException(
                    "APP_EMAIL_HMAC_KEY no está configurada. Genera una con: openssl rand -base64 32");
        }
        if (otpPepper == null || otpPepper.isBlank()) {
            throw new IllegalStateException("APP_OTP_PEPPER no está configurada.");
        }

        byte[] decodedAesKey = Base64.getDecoder().decode(aesKeyBase64);
        if (decodedAesKey.length != 32) {
            throw new IllegalStateException("APP_AES_KEY debe decodificar a 32 bytes (AES-256).");
        }
        this.aesKey = new SecretKeySpec(decodedAesKey, "AES");
        this.hmacKeyBytes = Base64.getDecoder().decode(hmacKeyBase64);
        this.otpPepperBytes = otpPepper.getBytes(StandardCharsets.UTF_8);
    }

    /** Cifra un texto plano con AES-256-GCM. El IV (aleatorio) se antepone al resultado. */
    public String encrypt(String plaintext) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));

            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            byte[] combined = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);

            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception e) {
            throw new IllegalStateException("Error cifrando el dato", e);
        }
    }

    /** Descifra un valor generado por encrypt(). */
    public String decrypt(String encoded) {
        try {
            byte[] combined = Base64.getDecoder().decode(encoded);
            byte[] iv = new byte[GCM_IV_LENGTH];
            byte[] ciphertext = new byte[combined.length - GCM_IV_LENGTH];
            System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH);
            System.arraycopy(combined, GCM_IV_LENGTH, ciphertext, 0, ciphertext.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));

            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Error descifrando el dato", e);
        }
    }

    /** Hash determinístico (HMAC-SHA256) del correo normalizado; sirve solo como índice de búsqueda. */
    public String hashEmail(String normalizedEmail) {
        return hmacSha256Hex(hmacKeyBytes, normalizedEmail);
    }

    /** Compara un código OTP recién ingresado contra el hash guardado, en tiempo constante. */
    public boolean matchesOtp(String submittedCode, String storedHash) {
        String submittedHash = hmacSha256Hex(otpPepperBytes, submittedCode);
        return MessageDigest.isEqual(
                submittedHash.getBytes(StandardCharsets.UTF_8),
                storedHash.getBytes(StandardCharsets.UTF_8));
    }

    /** Hash de un código OTP nuevo, antes de guardarlo (nunca se guarda el código en claro). */
    public String hashOtp(String code) {
        return hmacSha256Hex(otpPepperBytes, code);
    }

    private String hmacSha256Hex(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            byte[] result = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(result.length * 2);
            for (byte b : result) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Error calculando HMAC", e);
        }
    }
}
