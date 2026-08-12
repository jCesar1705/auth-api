package mx.cinvestav.authapi.dto;

public class PendingResponse {

    private final String pendingToken;

    /** "register-verify" o "login-verify": le indica al cliente a qué endpoint llamar después. */
    private final String nextStep;

    private final String message;

    public PendingResponse(String pendingToken, String nextStep, String message) {
        this.pendingToken = pendingToken;
        this.nextStep = nextStep;
        this.message = message;
    }

    public String getPendingToken() {
        return pendingToken;
    }

    public String getNextStep() {
        return nextStep;
    }

    public String getMessage() {
        return message;
    }
}
