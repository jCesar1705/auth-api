# auth-api — Login/registro con MFA (contraseña + OTP por correo)

API REST en Spring Boot que emite un JWT firmado con RSA (RS256) solo
después de que el usuario pasa **ambos factores**: contraseña y código de
un solo uso enviado por correo. Ese token es el que Sistema Ana y Sistema
Yanitzia usarán para confiar en la identidad del usuario, sin tocar esta
base de datos.

Nota sobre la versión: el proyecto usa **Spring Boot 3.5.16** (la última
del línea 3.x). Existe ya Spring Boot 4.x, pero introduce varios cambios
de ruptura (Jackson 3, nuevos valores por defecto de Spring Security,
reorganización de starters) — 3.5.x sigue siendo la opción más
documentada y estable para este proyecto. Si más adelante quieren migrar,
Spring publica una guía oficial de migración.

## 1. Requisitos

- JDK 17+
- Maven 3.9+ (o usa el `Dockerfile`, que no requiere Maven instalado)
- Docker + Docker Compose (para MySQL, o para todo el stack)

## 2. Generar las llaves RSA para JWT

```bash
mkdir -p keys
openssl genpkey -algorithm RSA -out keys/private_key.pem -pkeyopt rsa_keygen_bits:2048
openssl rsa -pubout -in keys/private_key.pem -out keys/public_key.pem
```

`keys/private_key.pem` **nunca se comparte** ni se sube al repositorio
(agrégalo a `.gitignore`). `keys/public_key.pem` es lo que le entregas a
tus compañeros para que Sistema Ana y Sistema Yanitzia puedan verificar
los tokens.

## 3. Configurar variables de entorno

```bash
cp .env.example .env
```

Genera las llaves de la aplicación:

```bash
openssl rand -base64 32   # para APP_AES_KEY
openssl rand -base64 32   # para APP_EMAIL_HMAC_KEY
```

Pon esos valores en `.env`, junto con un valor propio para `APP_OTP_PEPPER`.
Si dejas `SMTP_USER`/`SMTP_PASSWORD` vacíos, la app entra en modo
desarrollo y el código OTP se imprime en la consola del servidor.

## 4. Ejecutar con Docker Compose (recomendado)

```bash
docker compose up --build
```

Levanta MySQL y la API juntas. La API queda en `http://localhost:8080`.

## 5. Ejecutar en local con Maven (alternativa)

Necesitas un MySQL corriendo (puedes usar solo el servicio de Mysql del
compose: `docker compose up mysql`) y exportar las variables de `.env` en
tu shell antes de:

```bash
mvn spring-boot:run
```

## 6. Endpoints

Todos bajo `/api/auth`, cuerpo y respuesta en JSON.

| Método | Ruta | Qué hace |
|---|---|---|
| POST | `/register` | Correo + contraseña → crea cuenta sin verificar, envía OTP, devuelve `pendingToken` |
| POST | `/register/verify` | `pendingToken` + `code` → verifica la cuenta |
| POST | `/register/resend` | `pendingToken` → reenvía el código de registro |
| POST | `/login` | Correo + contraseña → si son válidos, envía OTP y devuelve `pendingToken` |
| POST | `/login/verify` | `pendingToken` + `code` → devuelve el `accessToken` (JWT RS256) final |
| POST | `/login/resend` | `pendingToken` → reenvía el código de login |
| GET | `/api/me` | Ejemplo de ruta protegida (`Authorization: Bearer <accessToken>`) |

### Ejemplo con curl

```bash
# 1. Registro
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"julio@example.com","password":"Passw0rd1"}'
# -> { "pendingToken": "...", "nextStep": "register-verify", "message": "..." }
# revisa la consola del servidor para ver el código OTP (modo dev)

# 2. Verificar registro
curl -X POST http://localhost:8080/api/auth/register/verify \
  -H "Content-Type: application/json" \
  -d '{"pendingToken":"<el token del paso 1>","code":"123456"}'

# 3. Login (paso 1: contraseña)
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"julio@example.com","password":"Passw0rd1"}'
# -> { "pendingToken": "...", "nextStep": "login-verify", ... }

# 4. Login (paso 2: OTP) — aquí se emite el JWT final
curl -X POST http://localhost:8080/api/auth/login/verify \
  -H "Content-Type: application/json" \
  -d '{"pendingToken":"<el token del paso 3>","code":"654321"}'
# -> { "accessToken": "eyJ...", "tokenType": "Bearer", "expiresInSeconds": 14400 }

# 5. Ruta protegida
curl http://localhost:8080/api/me -H "Authorization: Bearer <accessToken>"
```

## 7. Decisiones de seguridad (para tu reporte)

- **Contraseñas**: hasheadas con BCrypt (12 rondas). Nunca se guardan ni
  se registran en texto plano.
- **Correo cifrado en reposo**: AES-256-GCM (`CryptoService`). Como GCM es
  no determinístico, las búsquedas por correo usan una columna aparte con
  un **HMAC-SHA256** del correo normalizado (determinístico, pero no
  reversible) — así nunca se hace `WHERE email = ?` sobre el texto plano
  ni sobre el cifrado directamente.
- **OTP**: 6 dígitos generados con `SecureRandom`, guardados solo como
  HMAC-SHA256 (con pepper), expiran a los 5 minutos, máximo 5 intentos,
  cooldown de 45s para reenviar. La comparación usa `MessageDigest.isEqual`
  (tiempo constante) para evitar ataques de temporización.
- **JWT (RS256)**: firmado con la llave privada, que nunca sale de este
  servicio. Sistema Ana y Sistema Yanitzia solo necesitan la llave
  pública para verificar — no pueden generar tokens válidos.
- **Confusión de JWT evitada a propósito**: cada token lleva un claim
  `type` (`pending` o `access`) y los de tipo `pending` llevan además
  `purpose` (`register` o `login`). El filtro de autenticación y los
  endpoints de verificación exigen el tipo/propósito exacto, así que un
  token pendiente jamás sirve como token de sesión, ni un token de
  registro sirve para verificar un login.
- **Fuerza bruta en login**: bloqueo temporal tras 5 contraseñas
  incorrectas en 15 minutos (contador en memoria — para producción con
  varias instancias, mover a Redis o a la base de datos).
- **No enumeración de usuarios**: el error de login es genérico ("correo
  o contraseña incorrectos"), sin indicar cuál de los dos falló.
- **CSRF desactivado a propósito**: es una API sin estado basada en
  tokens Bearer, no en cookies de sesión — el ataque CSRF depende
  justamente de que el navegador adjunte credenciales automáticamente
  (cookies), algo que no pasa con `Authorization: Bearer`. Vale la pena
  explicar esta decisión en el reporte, no solo mencionarla.

## 8. Limitaciones conocidas (para mencionar en el reporte)

- `ddl-auto: update` crea/actualiza el esquema automáticamente — cómodo
  para el curso, pero en producción real se usaría Flyway o Liquibase.
- El bloqueo por fuerza bruta vive en memoria del proceso; se reinicia si
  reinician el servidor y no se comparte entre instancias.
- No hay pruebas automatizadas todavía (buen siguiente paso si da tiempo).

## 9. Estructura del proyecto

```
auth-api/
  pom.xml
  Dockerfile
  docker-compose.yml
  .env.example
  keys/                      # llaves RSA (no se sube al repo)
  src/main/java/mx/cinvestav/authapi/
    AuthApiApplication.java
    config/SecurityConfig.java
    controller/AuthController.java, MeController.java
    crypto/CryptoService.java        # AES-256-GCM + HMAC-SHA256
    dto/                              # requests/responses
    entity/User.java, OtpCode.java
    exception/ApiException.java, GlobalExceptionHandler.java
    repository/UserRepository.java, OtpCodeRepository.java
    security/JwtKeyProvider.java, JwtService.java,
             JwtAuthenticationFilter.java, RateLimitService.java
    service/AuthService.java, OtpService.java, EmailService.java
  src/main/resources/application.yml
```
