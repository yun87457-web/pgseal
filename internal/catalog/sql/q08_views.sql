-- Q8: views / materialized views (definition hashed; security_invoker parsed from reloptions on PG15+).
SELECT c.oid,
       n.nspname::text,
       c.relname::text,
       c.relkind::text,
       pg_catalog.pg_get_userbyid(c.relowner)::text AS owner,
       COALESCE(c.reloptions, '{}'::text[]) AS reloptions,
       pg_catalog.md5(COALESCE(pg_catalog.pg_get_viewdef(c.oid, true), '')) AS definition_hash,
       ARRAY(SELECT (CASE WHEN a.grantee = 0 THEN 'public'
                          ELSE pg_catalog.pg_get_userbyid(a.grantee)::text END) || '|' || a.privilege_type
               FROM pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) AS a
              ORDER BY 1) AS grants
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('v', 'm')
   AND {{SCHEMA_FILTER:n.nspname}}
   AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend dep
                    WHERE dep.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                      AND dep.objid = c.oid AND dep.deptype = 'e')
 ORDER BY 2, 3
