CREATE DATABASE IF NOT EXISTS threat_detector;

USE threat_detector;

CREATE TABLE events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    event_time DATETIME(6),
    result VARCHAR(10),
    username VARCHAR(100),
    source_ip VARCHAR(45),
    UNIQUE (event_time, result, username, source_ip)
);

CREATE TABLE alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    rule_name VARCHAR(30),
    severity VARCHAR(10),
    source_ip VARCHAR(45),
    event_time DATETIME(6),
    username VARCHAR(100),
    total INT,
    UNIQUE (event_time, source_ip, rule_name),
    UNIQUE (event_time, username, rule_name)
);

CREATE TABLE sudo_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    event_time DATETIME(6),
    result VARCHAR(10),
    username VARCHAR(100),
    command TEXT,
    UNIQUE (event_time, result, username)
);