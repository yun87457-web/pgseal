-- Attestation: prove the capture role can read zero user rows.
SELECT (SELECT pg_catalog.count(*)
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
           AND {{SYSTEM_SCHEMA_FILTER:n.nspname}}
           AND pg_catalog.has_any_column_privilege(c.oid, 'SELECT'))::int4 AS select_privileged_tables,
       COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER), false) AS rolsuper,
       COALESCE((SELECT r.rolbypassrls FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER), false) AS rolbypassrls,
       pg_catalog.current_setting('default_transaction_read_only') = 'on' AS default_transaction_read_only
