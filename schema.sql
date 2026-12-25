CREATE DATABASE IF NOT EXISTS threat_detector;

USE threat_detector;

CREATE TABLE events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    event_time DATETIME,
    result VARCHAR(10),
    username VARCHAR(100),
    source_ip VARCHAR(45)
);