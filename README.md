# Spring Security RBAC Sessions

A secure Spring Boot application demonstrating advanced security features including custom authentication, OAuth2 integration with Google, JDBC-based session management, IP validation, and fine-grained permission control using JOOQ.

## Project Description

This application is a comprehensive Spring Security demonstration project that implements:

- Form-based authentication with custom login
- OAuth2/OpenID Connect integration (Google)
- JDBC session management with Spring Session
- IP-based session validation to prevent session hijacking
- Role-Based Access Control (RBAC) with custom permission evaluation
- CSRF protection for secure API endpoints
- JOOQ for type-safe database operations
- Thymeleaf templates for server-side rendering

## Tech Stack

### Core Technologies

- **Java**: 17 (Jakarta EE)
- **Spring Boot**: 3.3.4
- **Build Tool**: Maven

### Key Dependencies

- Spring Boot Starter Web
- Spring Boot Starter Security
- Spring Boot Starter OAuth2 Client
- Spring Session JDBC
- Spring Boot Starter JOOQ
- Spring Boot Starter Thymeleaf
- MariaDB JDBC Driver 3.3.3
- Spring Boot Starter Actuator

### Database

- **MariaDB** - Primary database (compatible with MySQL)

## Prerequisites

Before running this application, ensure you have:

1. **Java Development Kit (JDK) 17** or higher
2. **Apache Maven 3.6+** (or use the included Maven wrapper)
3. **MariaDB 10.5+** (or MySQL 8.0+)
4. **Google Cloud Console Account** (for OAuth2 credentials)

## Configuration

### Database Setup

Create the database and user:

```sql
CREATE DATABASE spring_db_dev;
CREATE USER 'spring_user'@'localhost' IDENTIFIED BY 'your_password';
GRANT ALL PRIVILEGES ON spring_db_dev.* TO 'spring_user'@'localhost';
FLUSH PRIVILEGES;
```

Create required tables:

```sql
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    active BOOLEAN DEFAULT TRUE
);

CREATE TABLE roles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL
);

CREATE TABLE user_roles (
    user_id INT NOT NULL,
    role_id INT NOT NULL,
    PRIMARY KEY (user_id, role_id),
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (role_id) REFERENCES roles(id)
);

CREATE TABLE permissions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL
);

CREATE TABLE role_permissions (
    role_id INT NOT NULL,
    permission_id INT NOT NULL,
    PRIMARY KEY (role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles(id),
    FOREIGN KEY (permission_id) REFERENCES permissions(id)
);

CREATE TABLE user_permissions (
    user_id INT NOT NULL,
    permission_id INT NOT NULL,
    granted BOOLEAN DEFAULT TRUE,
    PRIMARY KEY (user_id, permission_id),
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (permission_id) REFERENCES permissions(id)
);
```

Getting Started and Endpoints

## Getting Started

### Build the Application

Using Maven wrapper (recommended):

```bash
./mvnw clean install
```

Or with system Maven:
`mvn clean install`

### Run the Application
Using Maven wrapper:
`./mvnw spring-boot:run`

Or with system Maven:
`mvn spring-boot:run`

Alternatively, run the JAR directly:
`java -jar target/spring-project-1-0.0.1-SNAPSHOT.jar`

The application will start on
http://localhost:8080

To Login:<br>
username: admin@example.com // or any other user email in table users <br> 
password: password



## API Endpoints

### Public Endpoints

- **GET** `/` - Redirects to login page
- **GET** `/login` - Login page (form & OAuth2)
- **GET** `/login-error` - Login error page

### Protected Endpoints

- **GET** `/dashboard` - User dashboard (requires authentication)
- **GET** `/csrf` - Get CSRF token JSON (requires authentication)
- **POST** `/api/secure-data` - Secure API endpoint (requires authentication + CSRF)

### Actuator Endpoints (Development Only)

- `/actuator/health` - Application health status
- `/actuator/beans` - All Spring beans
- `/actuator/sessions` - Active sessions
- `/actuator/configprops` - Configuration properties

**Warning**: Disable actuator endpoints in production or secure them appropriately.

## Security Features

### 1. Multi-Factor Authentication Support

- Form-based login with username/password
- OAuth2/OIDC via Google

### 2. Session Security

- **JDBC-backed sessions** (survives application restarts)
- **IP validation filter** (prevents session hijacking)
- Configurable session timeout (30 minutes default)

### 3. CSRF Protection

- Enabled for all state-changing operations
- Token available via `/csrf` endpoint

### 4. Fine-Grained Permissions

- Role-based access control (RBAC)
- Custom permission evaluator for resource-level access
- User-specific permission overrides

### 5. Password Security

- BCrypt password encoding
- Configurable password encoder strength

## Development

### Enable Debug Logging

For detailed security logs during development:

```properties
logging.level.org.springframework.security=DEBUG
logging.level.org.springframework.security.web.FilterChainProxy=TRACE
```

### Testing Authentication
**Form Login:**
`curl -X POST http://localhost:8080/login -d "username=testuser&password=testpass" -c cookies.txt`

**Access Protected Endpoint:**
`curl http://localhost:8080/dashboard -b cookies.txt`

**Get CSRF Token:**
`curl http://localhost:8080/csrf -b cookies.txt`

## Production Considerations

1. **Disable Actuator** or restrict access:
   ```properties
   management.endpoints.web.exposure.include=health,info
   ```

2. **Use HTTPS** in production:
   ```properties
   server.ssl.enabled=true
   server.ssl.key-store=classpath:keystore.p12
   server.ssl.key-store-password=YOUR_KEYSTORE_PASSWORD
   ```

3. **Externalize secrets** using environment variables or secret management services

4. **Configure session persistence** with connection pooling for production databases

5. **Adjust logging levels**:
   ```properties
   logging.level.org.springframework.security=WARN
   ```

## Troubleshooting

### Table 'SPRING_SESSION' doesn't exist

**Solution**: Set `spring.session.jdbc.initialize-schema=always` for the first run.

### OAuth2 redirect fails

**Solution**: Verify redirect URI matches Google Cloud Console configuration exactly.

### Session lost after application restart

**Solution**: Ensure `spring.session.store-type=jdbc` is configured and database is accessible.

### IP validation blocks legitimate users

**Solution**: Check proxy/load balancer X-Forwarded-For headers in `ClientIpResolver`.

## License

This project is intended for educational and demonstration purposes.

## Contributors

Development team at `home.securityrbacsession`

---

**Last Updated**: 2026-08-17