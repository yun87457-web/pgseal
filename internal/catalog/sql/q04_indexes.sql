-- Q4: indexes incl. validity (failed CONCURRENTLY builds) and partial predicates.
SELECT i.indrelid,
       ic.relname::text,
       am.amname::text,
       i.indisunique,
       i.indisprimary,
       i.indisvalid,
       i.indisready,
       i.indkey::int2[] AS key_attnums,
       COALESCE(pg_catalog.pg_get_expr(i.indpred, i.indrelid, true), '') AS predicate,
       pg_catalog.pg_get_indexdef(i.indexrelid) AS definition
  FROM pg_catalog.pg_index i
  JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
  JOIN pg_catalog.pg_am am ON am.oid = ic.relam
  JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'p', 'f')
   AND {{SCHEMA_FILTER:n.nspname}}
 ORDER BY 1, 2
