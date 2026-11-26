-- Q6: enum types with labels in sort order.
SELECT n.nspname::text,
       t.typname::text,
       ARRAY(SELECT e.enumlabel::text
               FROM pg_catalog.pg_enum e
              WHERE e.enumtypid = t.oid
              ORDER BY e.enumsortorder) AS labels
  FROM pg_catalog.pg_type t
  JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
 WHERE t.typtype = 'e'
   AND {{SCHEMA_FILTER:n.nspname}}
   AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend dep
                    WHERE dep.classid = 'pg_catalog.pg_type'::pg_catalog.regclass
                      AND dep.objid = t.oid AND dep.deptype = 'e')
 ORDER BY 1, 2
