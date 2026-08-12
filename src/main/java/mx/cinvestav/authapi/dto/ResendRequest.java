package mx.cinvestav.authapi.dto;

import jakarta.validation.constraints.NotBlank;

public class ResendRequest {

    @NotBlank(message = "El token pendiente es obligatorio")
    private String pendingToken;

    public String getPendingToken() {
        return pendingToken;
    }

    public void setPendingToken(String pendingToken) {
        this.pendingToken = pendingToken;
    }
}
