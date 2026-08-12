package mx.cinvestav.authapi.controller;

import jakarta.validation.Valid;
import mx.cinvestav.authapi.dto.AuthResponse;
import mx.cinvestav.authapi.dto.LoginRequest;
import mx.cinvestav.authapi.dto.MessageResponse;
import mx.cinvestav.authapi.dto.PendingResponse;
import mx.cinvestav.authapi.dto.RegisterRequest;
import mx.cinvestav.authapi.dto.ResendRequest;
import mx.cinvestav.authapi.dto.VerifyOtpRequest;
import mx.cinvestav.authapi.service.AuthService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<PendingResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.ok(authService.register(request));
    }

    @PostMapping("/register/verify")
    public ResponseEntity<MessageResponse> verifyRegistration(@Valid @RequestBody VerifyOtpRequest request) {
        return ResponseEntity.ok(authService.verifyRegistration(request));
    }

    @PostMapping("/register/resend")
    public ResponseEntity<MessageResponse> resendRegistration(@Valid @RequestBody ResendRequest request) {
        return ResponseEntity.ok(authService.resendRegistration(request));
    }

    @PostMapping("/login")
    public ResponseEntity<PendingResponse> login(@Valid @RequestBody LoginRequest request) {
        return ResponseEntity.ok(authService.login(request));
    }

    @PostMapping("/login/verify")
    public ResponseEntity<AuthResponse> verifyLogin(@Valid @RequestBody VerifyOtpRequest request) {
        return ResponseEntity.ok(authService.verifyLogin(request));
    }

    @PostMapping("/login/resend")
    public ResponseEntity<MessageResponse> resendLogin(@Valid @RequestBody ResendRequest request) {
        return ResponseEntity.ok(authService.resendLogin(request));
    }
}
