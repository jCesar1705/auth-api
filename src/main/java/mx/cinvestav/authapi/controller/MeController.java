package mx.cinvestav.authapi.controller;

import jakarta.servlet.http.HttpServletRequest;
import mx.cinvestav.authapi.dto.MessageResponse;
import mx.cinvestav.authapi.service.AuthService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Endpoint protegido de ejemplo. Solo responde si el filtro JWT autenticó
 * la petición (Authorization: Bearer <access token>). Sistema Ana y
 * Sistema Yanitzia implementarían algo equivalente con la llave pública.
 */
@RestController
public class MeController {

    private final AuthService authService;

    public MeController(AuthService authService) {
        this.authService = authService;
    }

    @GetMapping("/api/me")
    public ResponseEntity<MessageResponse> me(HttpServletRequest request) {
        Long userId = (Long) request.getAttribute("userId");
        String email = authService.getDecryptedEmail(userId);
        return ResponseEntity.ok(new MessageResponse("Autenticado como: " + email));
    }
}
