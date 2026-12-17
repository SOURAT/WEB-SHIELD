-- Web-Shield MySQL InnoDB Schema
-- Run this once against your dedicated `web_shield` database.

CREATE DATABASE IF NOT EXISTS web_shield
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE web_shield;

CREATE TABLE IF NOT EXISTS blocked_ips (
  ip VARCHAR(45) PRIMARY KEY,
  reason VARCHAR(100) NOT NULL,
  strikes INT NOT NULL DEFAULT 1,
  blocked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at DATETIME NOT NULL,
  INDEX idx_expires_at (expires_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_events (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  ip VARCHAR(45) NOT NULL,
  path VARCHAR(255) NOT NULL,
  event_type VARCHAR(50) NOT NULL,
  details VARCHAR(255) DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_created_at (created_at),
  INDEX idx_ip_created (ip, created_at)
) ENGINE=InnoDB;

-- Optional: least-privilege database user example (adjust password & host)
-- CREATE USER 'shield_app'@'127.0.0.1' IDENTIFIED BY 'STRONG_PASSWORD';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON web_shield.* TO 'shield_app'@'127.0.0.1';
-- FLUSH PRIVILEGES;
