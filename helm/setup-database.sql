-- Prepare a MySQL 8.4 server for STIG Manager: creates the application
-- database and user. STIG Manager creates its own tables on first start.
--
-- Run as an administrative user (on RDS, the master user). Safe to re-run.
--
--   mysql -h <host> -u admin -p < setup-database.sql
--
-- The first run prints a generated password for the stigman user. Use it as
-- STIGMAN_DB_PASSWORD; it is not shown again.

CREATE DATABASE IF NOT EXISTS stigman;

CREATE USER IF NOT EXISTS 'stigman'@'%' IDENTIFIED BY RANDOM PASSWORD;

GRANT ALL ON stigman.* TO 'stigman'@'%';
GRANT SELECT ON performance_schema.* TO 'stigman'@'%';

-- STIG Manager's Jobs feature needs the event scheduler: this should print ON.
SELECT @@global.event_scheduler AS event_scheduler;
