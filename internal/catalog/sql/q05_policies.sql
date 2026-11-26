-- Q5: row-level security policies.
SELECT p.polrelid,
       p.polname::text,
       p.polcmd::text,
       p.polpermissive,
       ARRAY(SELECT (CASE WHEN r.oid = 0 THEN 'public'
                          ELSE pg_catalog.pg_get_userbyid(r.oid)::text END)
               FROM pg_catalog.unnest(p.polroles) AS r(oid)
              ORDER BY 1) AS roles,
       COALESCE(pg_catalog.pg_get_expr(p.polqual, p.polrelid, true), '') AS qual,
       COALESCE(pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid, true), '') AS with_check
  FROM pg_catalog.pg_policy p
  JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE {{SCHEMA_FILTER:n.nspname}}
 ORDER BY 1, 2
