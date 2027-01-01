# Enterprise Spring Security: RBAC, OAuth2/OIDC & Distributed Sessions

[![Java 17](https://img.shields.io/badge/Java-17-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white)](https://openjdk.org/projects/jdk/17/)
[![Spring Boot](https://img.shields.io/badge/Spring_Boot-3.3.4-6DB33F?style=for-the-badge&logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Spring Security](https://img.shields.io/badge/Spring_Security-6.x-6DB33F?style=for-the-badge&logo=springsecurity&logoColor=white)](https://spring.io/projects/spring-security)
[![jOOQ](https://img.shields.io/badge/jOOQ-Type_Safe_SQL-3D596D?style=for-the-badge)](https://www.jooq.org/)
[![MariaDB](https://img.shields.io/badge/MariaDB-10.5+-003545?style=for-the-badge&logo=mariadb&logoColor=white)](https://mariadb.org/)
[![OAuth2 / OIDC](https://img.shields.io/badge/OAuth2_/_OIDC-Google_Identity-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://developers.google.com/identity)

A production-grade reference architecture demonstrating advanced Spring Security patterns: dual-flow authentication (Form + Google OAuth2/OIDC) with automatic Just-In-Time (JIT) user provisioning, distributed JDBC-backed session management with concurrent limits, active IP anti-hijacking validation, and fine-grained Role-Based Access Control (RBAC) with user permission overrides using type-safe **jOOQ** queries.

---

## Table of Contents

- [Key Technical Highlights](#key-technical-highlights)
- [System Architecture & Security Flows](#system-architecture--security-flows)
  - [1. Dual Authentication & User Sync Flow](#1-dual-authentication--user-sync-flow)
  - [2. IP Validation & Session Hijacking Defense](#2-ip-validation--session-hijacking-defense)
  - [3. Hierarchical Permission Evaluation](#3-hierarchical-permission-evaluation)
- [CSRF & CORS Security Architecture](#csrf--cors-security-architecture)
  - [Thymeleaf Meta Tags vs. Dynamic /csrf Endpoint](#thymeleaf-meta-tags-vs-dynamic-csrf-endpoint)
  - [Content Security Policy (CSP) & External Script Binding](#content-security-policy-csp--external-script-binding)
  - [CORS & Same-Origin Strategy](#cors--same-origin-strategy)
- [Database Schema & RBAC Design](#database-schema--rbac-design)
- [Project Directory Structure](#project-directory-structure)
- [Tech Stack & Tooling](#tech-stack--tooling)
- [Authentication & Login Guide](#authentication--login-guide)
- [API & Endpoint Specification](#api--endpoint-specification)
- [CLI Testing & Curl Workflow](#cli-testing--curl-workflow)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Database Setup](#database-setup)
  - [Application Configuration](#application-configuration)
  - [Build and Run Workflows](#build-and-run-workflows)
  - [Running the Test Suite](#running-the-test-suite)
- [Development & Observability Tools](#development--observability-tools)
- [Production Readiness Checklist](#production-readiness-checklist)

---

## Key Technical Highlights

- **Dual Authentication Strategy (Form & OIDC/OAuth2):** Unified security pipeline supporting local BCrypt-hashed credentials via `CustomUserDetailsService` and external Google OAuth2/OpenID Connect. Local user accounts and default role mappings (`ROLE_USER`, `ROLE_OAUTH2_USER`) are provisioned Just-In-Time (JIT) upon first social login.
- **Distributed Session Architecture:** Persistent, database-backed HTTP sessions managed via **Spring Session JDBC** (`SPRING_SESSION`), enabling seamless horizontal scaling, fault tolerance across server restarts, and strict concurrent session enforcement (max 2 active sessions per user).
- **Anti-Session Hijacking with Proxy-Aware IP Binding:** Custom `IpValidationFilter` and `ClientIpResolver` inspect upstream headers (`X-Forwarded-For`, `X-Real-IP`, `Proxy-Client-IP`, `WL-Proxy-Client-IP`) to detect mid-session client IP mutations and immediately invalidate compromised sessions.
- **Fine-Grained RBAC & Dynamic Permission Overrides:** Implements Spring Security's `PermissionEvaluator` via `CustomPermissionEvaluator`, using type-safe **jOOQ** queries to resolve both role-inherited permissions (`role_permissions`) and explicit user-level grants/overrides (`user_permissions`).
- **Comprehensive CSRF & Security Headers:** Cookie-based CSRF protection (`CookieCsrfTokenRepository`), automatic AJAX token injection, strict Content Security Policy (CSP), and `X-Frame-Options: DENY` clickjacking mitigation.

---

## System Architecture & Security Flows

### 1. Dual Authentication & User Sync Flow

```
   [ Local User ]                      [ Google OIDC User ]
         |                                      |
         v                                      v
  POST /login                            GET /oauth2/authorization/google
         |                                      |
  CustomUserDetailsService                      v
         |                               Google Identity Provider
         v                                      |
  jOOQ: Query USERS & ROLES                     v
         |                               CustomOidcUserService / CustomOAuth2UserService
         |                                      |
         |                               jOOQ: findOrCreateUser() + assign default roles
         \____________________   ______________/
                              \ /
                               v
                  Authentication Success Handler
                               |
               1. Create Spring Session in MariaDB
               2. ClientIpResolver -> Bind IP to Session
               3. Redirect to /dashboard
```

---

### 2. IP Validation & Session Hijacking Defense

Every incoming HTTP request passes through `IpValidationFilter` prior to standard authentication filters:

```
Incoming Request ──> [ IpValidationFilter ]
                             │
                  Session has "clientIp"?
                   ├── No  ──> Pass through (Continue filter chain)
                   └── Yes ──> Extract current IP from headers (X-Forwarded-For, etc.)
                                    │
                               IPs Match?
                                ├── Yes ──> Pass through
                                └── No  ──> Session.invalidate() 
                                            Redirect to /login?invalid
```

---

### 3. Hierarchical Permission Evaluation

Method security expressions like `@PreAuthorize("hasPermission(#id, 'DOCUMENT', 'READ')")` delegate to `CustomPermissionEvaluator`:

```
Method Invocation ──> CustomPermissionEvaluator.hasPermission()
                              │
                    Query 1: Role-Based Grant
                    SELECT COUNT(*) FROM users u
                    JOIN user_roles ur ON ...
                    JOIN role_permissions rp ON ...
                    JOIN permissions p ON ...
                    WHERE u.username = :user AND p.name = 'DOCUMENT_READ'
                              │
                    Found? ── Yes ──> [ Access Granted ]
                              │ No
                    Query 2: Direct User-Specific Override
                    SELECT COUNT(*) FROM users u
                    JOIN user_permissions up ON ...
                    JOIN permissions p ON ...
                    WHERE u.username = :user AND p.name = 'DOCUMENT_READ' AND up.granted = true
                              │
                    Found? ── Yes ──> [ Access Granted ]
                           └── No  ──> [ Access Denied (403) ]
```

---

## CSRF & CORS Security Architecture

### Thymeleaf Meta Tags vs. Dynamic `/csrf` Endpoint

Spring Security enforces state-changing protection (`POST`, `PUT`, `DELETE`) via `CookieCsrfTokenRepository`. Because modern versions of Spring Security set `HttpOnly` on the `XSRF-TOKEN` cookie by default to prevent XSS exfiltration, client-side JavaScript cannot read the token directly from `document.cookie`.

This project implements two distinct token distribution patterns:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               CSRF TOKEN DISTRIBUTION                                 │
├───────────────────────────────────────────┬────────────────────────────────────────────┤
│ Pattern A: In-Page Thymeleaf Meta Tags    │ Pattern B: REST Endpoint (/csrf)           │
├───────────────────────────────────────────┼────────────────────────────────────────────┤
│ • Used by: Server-rendered dashboard UI   │ • Used by: REST clients, SPAs, curl, CLI  │
│ • Mechanism: Injected at HTML render time │ • Mechanism: Explicit GET /csrf HTTP call  │
│ • Latency: 0ms (no extra HTTP request)    │ • Latency: Requires 1 HTTP network trip    │
│ • Transport: <meta name="_csrf" ... />    │ • Transport: JSON payload                  │
└───────────────────────────────────────────┴────────────────────────────────────────────┘
```

1. **Dashboard UI Flow (`dashboard.html` & `security.js`):**
   - When Thymeleaf renders `dashboard.html`, it embeds the active token into standard HTML meta tags:
     ```html
     <meta name="_csrf" th:content="${_csrf.token}"/>
     <meta name="_csrf_header" th:content="${_csrf.headerName}"/>
     ```
   - When the user clicks **"Make Secure AJAX Request"**, `security.js` reads the meta tags and attaches the header:
     ```javascript
     const token = document.querySelector('meta[name="_csrf"]').getAttribute('content');
     const header = document.querySelector('meta[name="_csrf_header"]').getAttribute('content');

     fetch('/api/secure-data', {
         method: 'POST',
         headers: {
             'Content-Type': 'application/json',
             [header]: token
         },
         body: JSON.stringify({ test: 'data' })
     });
     ```
   - `TestController` verifies the token and responds with:
     ```json
     {
       "message": "CSRF protection worked!",
       "received": { "test": "data" },
       "timestamp": 1796707689462
     }
     ```

2. **REST / CLI Flow (`CsrfController` at `/csrf`):**
   - Non-browser clients or Single-Page Applications (SPA) request the token on demand via `GET /csrf`:
     ```json
     {
       "parameterName": "_csrf",
       "token": "srGcUut0VhbX6-l8CDiRkbn5OGgp0TN...",
       "headerName": "X-XSRF-TOKEN"
     }
     ```
   - The client extracts the `token` and sends it back in the `X-XSRF-TOKEN` header on state-changing API requests.

### Content Security Policy (CSP) & External Script Binding

The application enforces a strict Content Security Policy in `SecurityConfig`:
```java
.contentSecurityPolicy(csp -> csp
    .policyDirectives("default-src 'self'; script-src 'self' https://trusted-cdn.com"))
```

Because `script-src 'self'` **blocks inline scripts and inline `onclick="..."` event handlers**, all JavaScript logic is externalized into `src/main/resources/static/js/security.js` and bound using non-intrusive event listeners (`btn.addEventListener('click', ...)`).

### CORS & Same-Origin Strategy

In this application, Thymeleaf templates, static assets, and Spring Boot REST controllers are co-located on the same domain and port (`http://localhost:8080`).

Because all requests originate from the same origin, cross-origin browser restrictions (CORS preflight checks) do not block traffic. However, `SecurityConfig` includes an explicit, defensive `CorsConfigurationSource` bean configured with:
- **Allowed Origins:** `http://localhost:8080` (Strict same-origin restriction)
- **Allowed Methods:** `GET`, `POST`, `PUT`, `DELETE`
- **Credentials Allowed:** `true` (Enables secure transmission of `SESSION` and `XSRF-TOKEN` cookies)

If the architecture is later decoupled (e.g., a React or Angular frontend hosted on a separate port or domain), this centralized CORS bean can be updated with the external origin without modifying individual controller annotations.

---

## Database Schema & RBAC Design

The complete schema and seed data are stored in **`src/main/resources/db/schema.sql`**, containing both the table definitions (DDL) and sample accounts (DML) for out-of-the-box testing:

```sql
CREATE DATABASE IF NOT EXISTS spring_db_dev;
USE spring_db_dev;

-- ============================================================
-- 1. Table Definitions (DDL)
-- ============================================================

-- Users Table
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    active TINYINT(1) DEFAULT 1
);

-- Roles Table
CREATE TABLE IF NOT EXISTS roles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL
);

-- User-Role Mapping (Many-to-Many)
CREATE TABLE IF NOT EXISTS user_roles (
    user_id INT NOT NULL,
    role_id INT NOT NULL,
    PRIMARY KEY (user_id, role_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

-- Permissions Table
CREATE TABLE IF NOT EXISTS permissions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL
);

-- Role-Permission Mapping
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id INT NOT NULL,
    permission_id INT NOT NULL,
    PRIMARY KEY (role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
);

-- User-Specific Permission Overrides
CREATE TABLE IF NOT EXISTS user_permissions (
    user_id INT NOT NULL,
    permission_id INT NOT NULL,
    granted BOOLEAN DEFAULT TRUE,
    PRIMARY KEY (user_id, permission_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
);

-- ============================================================
-- 2. Sample Data Seeding (DML)
-- ============================================================

-- Base Roles
INSERT IGNORE INTO roles (id, name) VALUES 
(1, 'ROLE_USER'),
(2, 'ROLE_ADMIN'),
(3, 'ROLE_OAUTH2_USER');

-- Fine-grained Permissions
INSERT IGNORE INTO permissions (id, name) VALUES 
(1, 'DOCUMENT_READ'),
(2, 'DOCUMENT_WRITE'),
(3, 'USER_READ'),
(4, 'REPORT_EXPORT');

-- Role-Permission Mappings
INSERT IGNORE INTO role_permissions (role_id, permission_id) VALUES 
(1, 1),
(2, 1),
(2, 2),
(2, 3),
(2, 4);

-- Seed Users (Password: 'password' | BCrypt hash: $2a$10$dXJ3SW6G7P50lGmMkkmwe.20cQQubK3.HZWzG3YB1tlRy.fqvM/BG)
INSERT IGNORE INTO users (id, username, email, password, active) VALUES 
(1, 'admin', 'admin@example.com', '$2a$10$dXJ3SW6G7P50lGmMkkmwe.20cQQubK3.HZWzG3YB1tlRy.fqvM/BG', 1),
(2, 'testuser', 'user@example.com', '$2a$10$dXJ3SW6G7P50lGmMkkmwe.20cQQubK3.HZWzG3YB1tlRy.fqvM/BG', 1);

-- User-Role Assignments
INSERT IGNORE INTO user_roles (user_id, role_id) VALUES 
(1, 2), -- admin -> ROLE_ADMIN
(2, 1); -- testuser -> ROLE_USER

-- User Permission Overrides
INSERT IGNORE INTO user_permissions (user_id, permission_id, granted) VALUES 
(2, 4, 1); -- user@example.com explicitly granted REPORT_EXPORT
```

> **Note on Spring Session:** Ensure Spring Session tables (`SPRING_SESSION`, `SPRING_SESSION_ATTRIBUTES`) are initialized via Spring Boot's automatic schema initializer (`spring.session.jdbc.initialize-schema=always` on first run) or via database migration scripts.

---

## Project Directory Structure

```text
spring-security-rbac-sessions/
├── src/
│   ├── main/
│   │   ├── java/home/securityrbacsession/
│   │   │   ├── SecurityRbacSessionApplication.java
│   │   │   │
│   │   │   ├── config/                        # Security & Infrastructure Configurations
│   │   │   │   ├── MethodSecurityConfig.java  # Method-level security & CustomPermissionEvaluator bean
│   │   │   │   ├── PasswordEncoderConfig.java # BCryptPasswordEncoder setup
│   │   │   │   └── SecurityConfig.java        # SecurityFilterChain, OAuth2, Session, CSP & CSRF
│   │   │   │
│   │   │   ├── controller/                    # Inbound Web & API Controllers
│   │   │   │   ├── CsrfController.java        # Dynamic CSRF Token Provider for REST/CLI
│   │   │   │   ├── LoginController.java       # Form login, dashboard & navigation routing
│   │   │   │   ├── SessionDebugController.java# Diagnostic endpoints for session inspection
│   │   │   │   └── TestController.java        # Secured REST endpoints (/api/secure-data)
│   │   │   │
│   │   │   ├── repository/                    # Data Access Layer
│   │   │   │   └── UserRepository.java        # Type-safe jOOQ queries for users & RBAC relations
│   │   │   │
│   │   │   ├── security/
│   │   │   │   ├── evaluator/
│   │   │   │   │   └── CustomPermissionEvaluator.java # Multi-tier RBAC & user permission resolver
│   │   │   │   ├── filter/
│   │   │   │   │   └── IpValidationFilter.java        # Anti-hijacking IP verification filter
│   │   │   │   ├── oauth2/
│   │   │   │   │   ├── CustomOAuth2User.java          # Serializable OAuth2 principal wrapper
│   │   │   │   │   └── CustomOidcUser.java            # Serializable OIDC principal with ID token claims
│   │   │   │   └── util/
│   │   │   │       └── ClientIpResolver.java          # Proxy-aware client IP extractor
│   │   │   │
│   │   │   └── service/                       # Business & Security Services
│   │   │       ├── CustomUserDetailsService.java      # Spring Security UserDetails adapter
│   │   │       └── UserService.java                   # User registration & OAuth2 JIT provisioning
│   │   │
│   │   └── resources/
│   │       ├── db/
│   │       │   └── schema.sql                 # MariaDB DDL definitions & baseline seed data
│   │       ├── static/
│   │       │   ├── css/styles.css             # UI styling
│   │       │   └── js/security.js             # CSP-compliant AJAX event handler with CSRF header injection
│   │       ├── templates/                     # Thymeleaf UI Templates (login.html, dashboard.html)
│   │       └── application-example.properties # Template configuration file
│   └── test/
│       └── java/home/securityrbacsession/     # Context load test
└── pom.xml
```

---

## Tech Stack & Tooling

| Component | Technology | Version | Description |
| :--- | :--- | :--- | :--- |
| **Language** | Java | 17 (LTS) | Modern language runtime (Records, Pattern Matching) |
| **Framework** | Spring Boot | 3.3.4 | Core enterprise runtime and autoconfiguration |
| **Security Engine** | Spring Security | 6.x | RBAC, Method Security, OIDC / OAuth2 Client |
| **Session Store** | Spring Session JDBC | 3.3.4 | Cluster-ready relational session persistence |
| **Persistence** | jOOQ | 3.19.x | Type-safe SQL builder and execution engine |
| **Production DB** | MariaDB | 10.5+ | Primary relational database (`mariadb-java-client:3.3.3`) |
| **Templating** | Thymeleaf | 3.x | Server-side HTML rendering with automated CSRF |
| **Password Hashing**| BCrypt | - | Adaptive key-derivation password encoder |
| **Observability** | Spring Boot Actuator | 3.3.4 | Production health, beans, and session metrics |

---

## Authentication & Login Guide

Once the application is running, navigate to:  
 **[http://localhost:8080](http://localhost:8080)** *(automatically redirects to `/login`)*

You can authenticate using either of the two flows:

### Option 1: Standard Form-Based Login
Enter the email and password of any user seeded in your MariaDB `users` table (from `schema.sql`):
- **Email:** `admin@example.com` *(or `user@example.com`)*
- **Password:** `password`

### Option 2: Google OAuth2 / OpenID Connect (Single Sign-On)
Click the **"Login with Google"** button on the login screen:
1. You will be redirected to Google's authentication consent screen.
2. Upon approval, Google redirects back to `{baseUrl}/login/oauth2/code/google`.
3. **Just-In-Time (JIT) Provisioning:** If your Google email is not yet in the local database, `UserService.findOrCreateUser()` automatically inserts a new record into the `users` table with a secure random password and assigns default authorities (`ROLE_USER`, `ROLE_OAUTH2_USER`).
4. You are immediately authenticated into the secure `/dashboard`.

---

## API & Endpoint Specification

> **Note on Anonymous Access:** In Spring Security, `Anonymous` endpoints (`permitAll()`) do not require user authentication credentials. Unauthenticated requests are assigned an `AnonymousAuthenticationToken` with `ROLE_ANONYMOUS`, allowing public pages, static assets, and pre-login CSRF token retrieval to pass securely through the security filter chain.

### Public Endpoints (Anonymous)
| HTTP Method | Path | Description | Access |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Redirects root to login view | Anonymous (`permitAll`) |
| `GET` | `/login` | Custom login page (Form login + Google OAuth2 button) | Anonymous (`permitAll`) |
| `GET` | `/login-error` | Login failure view with alert notifications | Anonymous (`permitAll`) |
| `GET` | `/csrf` | Returns CSRF token metadata (`token`, `headerName`, `parameterName`) | Anonymous (`permitAll`) |

### Protected Endpoints
| HTTP Method | Path | Description | Access |
| :--- | :--- | :--- | :--- |
| `GET` | `/dashboard` | User dashboard view | `Authenticated` |
| `POST` | `/api/secure-data` | Secure JSON payload processing endpoint | `Authenticated + Valid CSRF` |
| `GET` | `/debug/session` | Inspect active session metadata and attributes | `Authenticated` |
| `GET` | `/debug/user` | Inspect current principal, authorities, and OIDC claims | `Authenticated` |

---

## CLI Testing & Curl Workflow

Because CSRF protection and distributed JDBC session tracking are strictly enforced, interacting with the application via `curl` requires handling both the `XSRF-TOKEN` cookie and the `X-XSRF-TOKEN` header.

`curl` automatically manages cookie persistence using:
- **`-c cookies.txt` (Cookie Jar / Write):** Saves response cookies (`SESSION`, `XSRF-TOKEN`) to a local file.
- **`-b cookies.txt` (Cookie Read / Send):** Reads stored cookies and attaches them to outbound requests.

### Step 1: Obtain Initial CSRF Token & Cookie
```bash
curl -i http://localhost:8080/csrf -c cookies.txt
```
*Response returns JSON containing the `token` string and saves the initial `XSRF-TOKEN` cookie into `cookies.txt`.*

### Step 2: Authenticate via Form Login
Send the login credentials while passing the CSRF token in the `X-XSRF-TOKEN` header and referencing `cookies.txt`:
```bash
curl -i -X POST http://localhost:8080/login \
  -H "X-XSRF-TOKEN: <CSRF_TOKEN_FROM_STEP_1>" \
  -d "username=admin@example.com&password=password" \
  -b cookies.txt -c cookies.txt
```
*Expected Result:* `HTTP/1.1 302 Found` with `Location: http://localhost:8080/dashboard` and a `Set-Cookie: SESSION=...` header indicating an active session in MariaDB.

### Step 3: Access Protected Endpoints
```bash
# Access the HTML dashboard
curl -i http://localhost:8080/dashboard -b cookies.txt

# Inspect current principal, authorities, and session details in JSON
curl -i http://localhost:8080/debug/user -b cookies.txt
curl -i http://localhost:8080/debug/session -b cookies.txt
```

### Step 4: Make Secure State-Changing POST Requests
When invoking secured API endpoints (`POST`, `PUT`, `DELETE`), pass the current CSRF token:
```bash
curl -i -X POST http://localhost:8080/api/secure-data \
  -H "Content-Type: application/json" \
  -H "X-XSRF-TOKEN: <CSRF_TOKEN_STRING>" \
  -d '{"test": "data"}' \
  -b cookies.txt
```

---

## Getting Started

### Prerequisites
- **JDK 17+**
- **Maven 3.8+**
- **MariaDB 10.5+** or **MySQL 8.0+**
- **Google Cloud Console OAuth2 Credentials** (Client ID & Secret)

### Database Setup
Execute the unified schema initialization script (which sets up all DDL tables and seeds default roles, permissions, and test accounts):
```bash
mariadb -u root -p < src/main/resources/db/schema.sql
```

### Application Configuration

1. Copy the example configuration:
   ```bash
   cp src/main/resources/application-example.properties src/main/resources/application.properties
   ```

2. Review and update `src/main/resources/application.properties`:

   ```properties
   spring.application.name=spring-security-rbac-sessions

   # Database Connection Properties
   spring.datasource.url=jdbc:mariadb://localhost:3306/spring_db_dev
   spring.datasource.username=spring_user
   spring.datasource.password=YOUR_DB_PASSWORD_HERE
   spring.datasource.driver-class-name=org.mariadb.jdbc.Driver

   # Spring Session Properties
   spring.session.store-type=jdbc
   spring.session.jdbc.initialize-schema=never
   spring.session.jdbc.table-name=SPRING_SESSION
   spring.session.timeout=PT30M

   # Google OAuth2 Configuration
   spring.security.oauth2.client.registration.google.client-id=YOUR_GOOGLE_CLIENT_ID_HERE
   spring.security.oauth2.client.registration.google.client-secret=YOUR_GOOGLE_CLIENT_SECRET_HERE
   spring.security.oauth2.client.registration.google.scope[0]=openid
   spring.security.oauth2.client.registration.google.scope[1]=profile
   spring.security.oauth2.client.registration.google.scope[2]=email
   spring.security.oauth2.client.registration.google.redirect-uri={baseUrl}/login/oauth2/code/{registrationId}
   spring.security.oauth2.client.provider.google.authorization-uri=https://accounts.google.com/o/oauth2/auth
   spring.security.oauth2.client.provider.google.token-uri=https://oauth2.googleapis.com/token
   spring.security.oauth2.client.provider.google.user-info-uri=https://www.googleapis.com/oauth2/v3/userinfo
   spring.security.oauth2.client.provider.google.user-name-attribute=sub

   # Thymeleaf Configuration
   spring.thymeleaf.prefix=classpath:/templates/
   spring.thymeleaf.suffix=.html
   spring.thymeleaf.mode=HTML
   spring.thymeleaf.encoding=UTF-8
   spring.thymeleaf.cache=false

   # Actuator Endpoints (Development)
   management.endpoints.web.exposure.include=*
   management.endpoint.health.show-details=always
   ```

### Build and Run Workflows

#### 1. In IntelliJ IDEA (Recommended)
- **Run the Application:** Open the **Maven Tool Window** (`View` -> `Tool Windows` -> `Maven`), click the **Execute Maven Goal (m)** icon, and execute:
  ```text
  mvn spring-boot:run
  ```
- **Alternative (Spring Boot Run Configuration):** Open `SecurityRbacSessionApplication.java` and click the green **Run (▶)** gutter icon directly on the `main` method.

#### 2. Via Maven CLI
- **Compile and Package:**
  ```bash
  ./mvnw clean package
  ```
- **Run with Maven Plugin:**
  ```bash
  ./mvnw spring-boot:run
  ```
- **Run Packaged Executable JAR:**
  ```bash
  java -jar target/spring-security-rbac-sessions-0.0.1-SNAPSHOT.jar
  ```

Access the application at [http://localhost:8080](http://localhost:8080).

### Running the Test Suite

#### In IntelliJ IDEA
Right-click `src/test/java` or `SecurityRbacSessionApplicationTests.java` and select **Run 'SecurityRbacSessionApplicationTests'**.

#### Via Maven CLI
```bash
./mvnw clean test
```

---

## Development & Observability Tools

### 1. Actuator Management Endpoints (Development)

When running locally with `management.endpoints.web.exposure.include=*`, you can inspect application internals:

| Endpoint | Description | Example URL |
| :--- | :--- | :--- |
| **Health** | Detailed status of application and database | [`http://localhost:8080/actuator/health`](http://localhost:8080/actuator/health) |
| **Beans** | All loaded Spring beans in application context | [`http://localhost:8080/actuator/beans`](http://localhost:8080/actuator/beans) |
| **Config Props** | Active `@ConfigurationProperties` and prefixes | [`http://localhost:8080/actuator/configprops`](http://localhost:8080/actuator/configprops) |
| **Sessions (by User)** | Active JDBC sessions for a specific username | [`http://localhost:8080/actuator/sessions?username=admin@example.com`](http://localhost:8080/actuator/sessions?username=admin@example.com) |
| **Session (by ID)** | Inspect attributes of a specific session ID | `http://localhost:8080/actuator/sessions/{sessionId}` |

> **Note on `/actuator/sessions`:** The Spring Session Actuator endpoint requires a `username` query parameter to query user sessions or a path variable for a specific `sessionId`. Calling it without parameters returns HTTP 400.

### 2. Spring Security Filter Chain & Authentication Tracing

To inspect the Spring Security filter chain execution and see granular authentication events during local development, enable debug logging in `application.properties`:

```properties
logging.level.org.springframework.security=DEBUG
logging.level.org.springframework.security.web=DEBUG
logging.level.org.springframework.security.authentication=DEBUG

# Enable deep tracing for the FilterChainProxy
logging.level.org.springframework.security.web.FilterChainProxy=TRACE
```

---

## Production Readiness Checklist

When deploying to a production environment:

1. **Enforce HTTPS / TLS:** Configure SSL/TLS termination at your reverse proxy (e.g., NGINX, Cloudflare) and set `server.forward-headers-strategy=NATIVE` to ensure accurate client IP resolution in `ClientIpResolver`.
2. **Restrict Actuator Endpoints:** Expose only needed endpoints (`health`, `info`) and bind them to an internal port:
   ```properties
   management.endpoints.web.exposure.include=health,info
   ```
3. **Session Schema Management:** Ensure `spring.session.jdbc.initialize-schema=never` in production and manage schema lifecycle with migration tools (Flyway / Liquibase).
4. **Secure Secret Storage:** Externalize Google OAuth2 secrets and database credentials using environment variables or a secret store (Vault, AWS Secrets Manager).
5. **Adjust Logging Levels:** Ensure debug logging is turned off in production (`logging.level.org.springframework.security=WARN`).

---
*Authored and maintained by Denis Boissé (2026).*
