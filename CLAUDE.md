# Project Guidelines for Claude AI Assistant

## Project Overview
This is a Spring Boot Security project that implements authentication, authorization, and secure session management. The 
application uses Spring Security for protecting RESTFul endpoints and managing user access.

## Technical Stack
- Java 17
- Spring Boot 3.x
- Spring Security
- RESTFul API architecture
- Existing MariaDB database 'spring_db_dev' for persistence in dev environment
- Existing module 'spring-liquibase' for managing 'spring_db_dev' database DDL modification with liquibase  
- H2 database 'spring_db_test' with JPA/hibernate for local testing 
- Custom login and logout page with thymeleaf 
- JOOQ for database queries and java entity/pojo/record/table generation in dev environment   
- using curl to test all endpoints
- locally URL is: http://localhost:8080

## Preferred Coding Patterns

### Authentication
- Use custom session-based authentication compatible with spring boot session JDBC
- Implement proper session validation with IP checking
- SSO with google API (OAUTH2)

### Authorization
- Use role-based access control via Spring Security annotations
- Implement method-level security with @PreAuthorize
- Validate roles against our custom roles table

### Security Configuration
- Always enable CSRF protection
- Implement proper headers (X-Frame-Options, Content-Security-Policy)
- Use SecurityFilterChain for configuring security rules