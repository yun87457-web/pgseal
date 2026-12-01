-- Q7: user functions/procedures (body hashed, never returned raw).
SELECT n.nspname::text,
       p.proname::text,
       pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
       p.prokind::text,
       p.prosecdef,
       COALESCE(r.rolname::text, '') AS owner,
       COALESCE(r.rolsuper, false) AS owner_superuser,
       COALESCE(r.rolbypassrls, false) AS owner_bypassrls,
       p.provolatile::text,
       COALESCE(p.proconfig, '{}'::text[]) AS config,
       pg_catalog.md5(COALESCE(p.prosrc, '')) AS body_hash,
       ARRAY(SELECT (CASE WHEN a.grantee = 0 THEN 'public'
                          ELSE pg_catalog.pg_get_userbyid(a.grantee)::text END) || '|' || a.privilege_type
               FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) AS a
              ORDER BY 1) AS grants
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  LEFT JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
 WHERE {{SCHEMA_FILTER:n.nspname}}
   AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend dep
                    WHERE dep.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
                      AND dep.objid = p.oid AND dep.deptype = 'e')
 ORDER BY 1, 2, 3
