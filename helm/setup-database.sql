-- Prepare a MySQL 8.4 server for STIG Manager: creates the application
-- database and user. STIG Manager creates its own tables on first start.
--
-- Run as an administrative user (on RDS, the master user). Safe to re-run.
--
--   mysql -h <host> -u admin -p --ssl-mode=REQUIRED < setup-database.sql
--
-- The first run prints a generated password for the stigman user. Use it as
-- STIGMAN_DB_PASSWORD; it is not shown again.

CREATE DATABASE IF NOT EXISTS stigman;

-- REQUIRE SSL: the account can only connect over TLS.
CREATE USER IF NOT EXISTS 'stigman'@'%' IDENTIFIED BY RANDOM PASSWORD REQUIRE SSL;

GRANT ALL ON stigman.* TO 'stigman'@'%';
GRANT SELECT ON performance_schema.* TO 'stigman'@'%';

-- STIG Manager's Jobs feature needs the event scheduler: this should print ON.
SELECT @@global.event_scheduler AS event_scheduler;
