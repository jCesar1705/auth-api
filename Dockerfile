# Etapa de build: compila con Maven dentro del contenedor
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B clean package -DskipTests

# Etapa final: solo el JRE + el jar ya compilado
# (usamos la variante sin "-alpine": esa build no siempre publica manifest
# para arm64/Apple Silicon, y la no-alpine sí es multiplataforma)
FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /app/target/*.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]