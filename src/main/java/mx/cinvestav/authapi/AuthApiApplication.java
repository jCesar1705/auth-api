package mx.cinvestav.authapi;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;

// Excluimos UserDetailsServiceAutoConfiguration: no usamos el
// UserDetailsService en memoria de Spring Security (autenticamos con JWT
// propio vía JwtAuthenticationFilter), así que no necesitamos el usuario
// con contraseña aleatoria que Spring genera por defecto.
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
public class AuthApiApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthApiApplication.class, args);
    }
}