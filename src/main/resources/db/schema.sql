CREATE DATABASE IF NOT EXISTS spring_db_dev;
USE spring_db_dev;

-- ============================================================
-- 1. Table Definitions (DDL)
-- ============================================================

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    active TINYINT(1) DEFAULT 1
);

CREATE TABLE IF NOT EXISTS roles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id INT NOT NULL,
    role_id INT NOT NULL,
    PRIMARY KEY (user_id, role_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS permissions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS role_permissions (
        role_id INT NOT NULL,
        permission_id INT NOT NULL,
        PRIMARY KEY (role_id, permission_id),
        FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
        FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
);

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

-- Roles
INSERT IGNORE INTO roles (id, name) VALUES
    (1, 'ROLE_USER'),
    (2, 'ROLE_ADMIN'),
    (3, 'ROLE_OAUTH2_USER');

-- Permissions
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

-- Users (BCrypt hash for 'password': $2a$10$dXJ3SW6G7P50lGmMkkmwe.20cQQubK3.HZWzG3YB1tlRy.fqvM/BG)
INSERT IGNORE INTO users (id, username, email, password, active) VALUES
    (1, 'admin', 'admin@example.com', '$2a$10$dXJ3SW6G7P50lGmMkkmwe.20cQQubK3.HZWzG3YB1tlRy.fqvM/BG', 1),
    (2, 'testuser', 'user@example.com', '$2a$10$dXJ3SW6G7P50lGmMkkmwe.20cQQubK3.HZWzG3YB1tlRy.fqvM/BG', 1);

-- User-Role Mappings
INSERT IGNORE INTO user_roles (user_id, role_id) VALUES
    (1, 2), -- admin -> ROLE_ADMIN
    (2, 1); -- testuser -> ROLE_USER

-- User Permission Overrides
INSERT IGNORE INTO user_permissions (user_id, permission_id, granted) VALUES
    (2, 4, 1); -- user@example.com explicitly granted REPORT_EXPORT