-- Q1: tables, partitioned parents, foreign tables + RLS flags + exploded grants.
SELECT c.oid,
       n.nspname::text,
       c.relname::text,
       c.relkind::text,
       c.relpersistence::text,
       c.relispartition,
       COALESCE(pn.nspname::text || '.' || pc.relname::text, '') AS parent_table,
       COALESCE(pg_catalog.pg_get_partkeydef(c.oid), '') AS partition_key,
       c.relrowsecurity,
       c.relforcerowsecurity,
       pg_catalog.pg_get_userbyid(c.relowner)::text AS owner,
       ARRAY(SELECT (CASE WHEN a.grantee = 0 THEN 'public'
                          ELSE pg_catalog.pg_get_userbyid(a.grantee)::text END) || '|' || a.privilege_type
               FROM pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) AS a
              ORDER BY 1) AS grants
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  LEFT JOIN pg_catalog.pg_inherits i ON i.inhrelid = c.oid AND c.relispartition
  LEFT JOIN pg_catalog.pg_class pc ON pc.oid = i.inhparent
  LEFT JOIN pg_catalog.pg_namespace pn ON pn.oid = pc.relnamespace
 WHERE c.relkind IN ('r', 'p', 'f')
   AND {{SCHEMA_FILTER:n.nspname}}
   AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend dep
                    WHERE dep.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                      AND dep.objid = c.oid AND dep.deptype = 'e')
 ORDER BY 2, 3
