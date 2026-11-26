-- Q10: volatile activity counters (pg_stat_user_tables) + planner estimates.
SELECT s.relid,
       s.schemaname::text,
       s.relname::text,
       c.reltuples::int8,
       c.relpages::int8,
       COALESCE(s.n_live_tup, 0),
       COALESCE(s.n_dead_tup, 0),
       COALESCE(s.n_tup_ins, 0),
       COALESCE(s.n_tup_upd, 0),
       COALESCE(s.n_tup_del, 0),
       COALESCE(s.n_mod_since_analyze, 0),
       COALESCE(s.seq_scan, 0),
       COALESCE(s.idx_scan, 0),
       s.last_autoanalyze,
       s.last_analyze
  FROM pg_catalog.pg_stat_user_tables s
  JOIN pg_catalog.pg_class c ON c.oid = s.relid
 WHERE {{SCHEMA_FILTER:s.schemaname}}
 ORDER BY 2, 3
