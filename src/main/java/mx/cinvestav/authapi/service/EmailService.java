package mx.cinvestav.authapi.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

/**
 * Si no hay credenciales SMTP configuradas, la app entra en "modo
 * desarrollo": el código OTP se imprime en la consola en vez de enviarse,
 * para poder probar el flujo sin una cuenta de correo real.
 */
@Service
public class EmailService {

    private final JavaMailSender mailSender;
    private final String fromAddress;
    private final boolean devMode;

    public EmailService(
            JavaMailSender mailSender,
            @Value("${app.mail.from}") String fromAddress,
            @Value("${spring.mail.host:}") String smtpHost,
            @Value("${spring.mail.username:}") String smtpUser,
            @Value("${spring.mail.password:}") String smtpPassword
    ) {
        this.mailSender = mailSender;
        this.fromAddress = fromAddress;
        this.devMode = isBlank(smtpHost) || isBlank(smtpUser) || isBlank(smtpPassword);
    }

    public void sendOtp(String toEmail, String code, String purpose) {
        String subject = "register".equals(purpose)
                ? "Código de verificación de registro"
                : "Código de inicio de sesión";
        String body = "Tu código de verificación es: " + code
                + "\n\nExpira en unos minutos. Si tú no solicitaste esto, ignora este mensaje.";

        if (devMode) {
            System.out.println("=".repeat(60));
            System.out.println("[MODO DEV] Correo simulado para: " + toEmail);
            System.out.println("Asunto: " + subject);
            System.out.println("Código OTP: " + code);
            System.out.println("=".repeat(60));
            return;
        }

        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(fromAddress);
        message.setTo(toEmail);
        message.setSubject(subject);
        message.setText(body);
        mailSender.send(message);
    }

    public boolean isDevMode() {
        return devMode;
    }

    private boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
