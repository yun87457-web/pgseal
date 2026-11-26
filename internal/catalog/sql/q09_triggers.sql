-- Q9: user (non-internal) triggers with enabled state.
SELECT t.tgrelid,
       t.tgname::text,
       t.tgenabled::text,
       pg_catalog.pg_get_triggerdef(t.oid, true) AS definition
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE NOT t.tgisinternal
   AND c.relkind IN ('r', 'p', 'f')
   AND {{SCHEMA_FILTER:n.nspname}}
 ORDER BY 1, 2
