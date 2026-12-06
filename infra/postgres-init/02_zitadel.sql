-- Create the Zitadel database on the shared PostgreSQL instance.
-- This script runs automatically on a fresh postgres volume via docker-entrypoint-initdb.d.
-- If the volume already exists, run manually:
--   docker-compose exec postgres psql -U agentum -c "CREATE DATABASE zitadel;"
--   docker-compose exec postgres psql -U agentum -c "GRANT ALL PRIVILEGES ON DATABASE zitadel TO agentum;"

SELECT 'CREATE DATABASE zitadel'
WHERE NOT EXISTS (
  SELECT FROM pg_database WHERE datname = 'zitadel'
)\gexec

GRANT ALL PRIVILEGES ON DATABASE zitadel TO agentum;
