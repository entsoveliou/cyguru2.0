-- Creates the cyguru_knowledge database if it does not already exist.
-- This file runs automatically on the FIRST container initialisation only.
-- For existing deployments the lifespan code handles creation gracefully.
SELECT 'CREATE DATABASE cyguru_knowledge OWNER cyguru'
WHERE NOT EXISTS (
    SELECT FROM pg_database WHERE datname = 'cyguru_knowledge'
)\gexec
