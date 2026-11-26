-- Q3: PK / UNIQUE / FK / CHECK / EXCLUSION constraints.
SELECT con.conrelid,
       con.conname::text,
       con.contype::text,
       con.convalidated,
       COALESCE(fn.nspname::text || '.' || fc.relname::text, '') AS ref_table,
       pg_catalog.pg_get_constraintdef(con.oid, true) AS definition
  FROM pg_catalog.pg_constraint con
  JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  LEFT JOIN pg_catalog.pg_class fc ON fc.oid = con.confrelid
  LEFT JOIN pg_catalog.pg_namespace fn ON fn.oid = fc.relnamespace
 WHERE con.conrelid <> 0
   AND con.contype IN ('p', 'u', 'f', 'c', 'x')
   AND c.relkind IN ('r', 'p', 'f')
   AND {{SCHEMA_FILTER:n.nspname}}
 ORDER BY 1, 2
