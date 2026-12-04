-- Q0: server environment (no user data).
SELECT pg_catalog.current_setting('server_version_num')::int4 AS server_version_num,
       pg_catalog.pg_is_in_recovery() AS in_recovery,
       pg_catalog.pg_postmaster_start_time() AS postmaster_start,
       (SELECT d.stats_reset
          FROM pg_catalog.pg_stat_database d
         WHERE d.datname = pg_catalog.current_database()) AS stats_reset,
       pg_catalog.current_setting('block_size')::int4 AS block_size,
       ARRAY(SELECT n.nspname::text
               FROM pg_catalog.pg_namespace n
              WHERE {{SCHEMA_FILTER:n.nspname}}
              ORDER BY n.nspname) AS scanned_namespaces
