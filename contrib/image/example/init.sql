-- Runs once, when the data directory is initialized. The queue role's user
-- may create its tables in the public schema of its database and nothing
-- else; the store creates and migrates its schema itself.
CREATE ROLE "sp-queue" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT USAGE, CREATE ON SCHEMA public TO "sp-queue";
