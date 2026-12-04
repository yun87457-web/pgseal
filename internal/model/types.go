package model

import "time"

const SchemaVersion = 1

// Severity represents finding impact level in strict descending order.
type Severity string

const (
	SeverityBreaking Severity = "BREAKING"
	SeverityWarn     Severity = "WARN"
	SeverityInfo     Severity = "INFO"
)

func (s Severity) Rank() int {
	switch s {
	case SeverityBreaking:
		return 3
	case SeverityWarn:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Perspective controls consumer vs producer severity interpretation.
type Perspective string

const (
	PerspectiveBoth     Perspective = "both"
	PerspectiveConsumer Perspective = "consumer"
	PerspectiveProducer Perspective = "producer"
)

// Attestation proves zero-row-access least-privilege execution.
type Attestation struct {
	SelectPrivilegedTables int    `json:"select_privileged_tables"`
	IsSuperuser            bool   `json:"is_superuser"`
	BypassRLS              bool   `json:"bypass_rls"`
	ReadOnlyTx             bool   `json:"read_only_tx"`
	PoolerDetected         string `json:"pooler_detected,omitempty"`
}

// SnapshotMeta holds non-deterministic capture metadata excluded from ContentHash.
type SnapshotMeta struct {
	CapturedAt      time.Time   `json:"captured_at"`
	ServerVersion   int         `json:"server_version_num"`
	InRecovery      bool        `json:"in_recovery"`
	PostmasterStart time.Time   `json:"postmaster_start_time,omitempty"`
	StatsReset      *time.Time  `json:"stats_reset,omitempty"`
	BlockSize       int         `json:"block_size"`
	Provider          string      `json:"provider,omitempty"`
	Label             string      `json:"label,omitempty"`
	ScannedNamespaces []string    `json:"scanned_namespaces,omitempty"`
	Attestation       Attestation `json:"attestation"`
}

// Snapshot is the deterministic schema lockfile (.pgseal/schema.lock.json).
// Volatile stats (reltuples, counters) live in StatsSample, never in Body.
type Snapshot struct {
	SchemaVersion int               `json:"schema_version"`
	ContentHash   string            `json:"content_hash"`
	SchemaHashes  map[string]string `json:"schema_hashes,omitempty"`
	TableHashes   map[string]string `json:"table_hashes,omitempty"`
	Meta          SnapshotMeta      `json:"meta"`
	Body          SchemaBody        `json:"body"`
}

// SchemaBody is the deterministic structural schema covered by ContentHash.
type SchemaBody struct {
	Tables    []Table    `json:"tables"`
	Views     []View     `json:"views"`
	Enums     []EnumType `json:"enums"`
	Functions []Function `json:"functions"`
}

// Table represents a user table, partitioned parent, or foreign table.
type Table struct {
	OID                 uint32       `json:"oid,omitempty"`
	Schema              string       `json:"schema"`
	Name                string       `json:"name"`
	RelKind             string       `json:"relkind"` // r, p, f
	Persistence         string       `json:"persistence,omitempty"`
	IsPartition         bool         `json:"is_partition,omitempty"`
	ParentTable         string       `json:"parent_table,omitempty"`
	PartitionKey        string       `json:"partition_key,omitempty"`
	PartitionCount      int          `json:"partition_count,omitempty"`
	Partitions          []string     `json:"partitions,omitempty"`
	RLSEnabled          bool         `json:"rls_enabled"`
	ForceRLS            bool         `json:"force_rls"`
	Owner               string       `json:"owner,omitempty"`
	Grants              []Grant      `json:"grants,omitempty"`
	Columns             []Column     `json:"columns"`
	Constraints         []Constraint `json:"constraints,omitempty"`
	Indexes             []Index      `json:"indexes,omitempty"`
	Policies            []Policy     `json:"policies,omitempty"`
	Triggers            []Trigger    `json:"triggers,omitempty"`
}

func (t Table) QualifiedName() string {
	return t.Schema + "." + t.Name
}

// Grant represents an exploded ACL entry from aclexplode().
type Grant struct {
	Grantee   string `json:"grantee"` // "public", "anon", "authenticated", role name
	Privilege string `json:"privilege"`
}

// Column represents a non-dropped column in pg_attribute.
type Column struct {
	AttNum    int16  `json:"attnum,omitempty"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	TypeOID   uint32 `json:"type_oid,omitempty"`
	TypeMod   int32  `json:"type_mod,omitempty"`
	NotNull   bool   `json:"not_null"`
	Default   string `json:"default,omitempty"`
	Identity  string `json:"identity,omitempty"`  // "", "a" (ALWAYS), "d" (BY DEFAULT)
	Generated string `json:"generated,omitempty"` // "", "s" (STORED)
}

// Constraint represents a PK, UNIQUE, FK, CHECK, or EXCLUSION constraint.
type Constraint struct {
	Name       string `json:"name"`
	Type       string `json:"type"` // p, u, f, c, x
	Validated  bool   `json:"validated"`
	RefTable   string `json:"ref_table,omitempty"`
	Definition string `json:"definition"`
}

// Index represents a pg_index entry.
type Index struct {
	Name       string  `json:"name"`
	AccessMeth string  `json:"method,omitempty"`
	Unique     bool    `json:"unique"`
	Primary    bool    `json:"primary"`
	Valid      bool    `json:"valid"`
	Ready      bool    `json:"ready"`
	KeyAttNums []int16 `json:"key_attnums,omitempty"`
	Predicate  string  `json:"predicate,omitempty"`
	Definition string  `json:"definition"`
}

// Policy represents a pg_policy entry on a table.
type Policy struct {
	Name       string   `json:"name"`
	Command    string   `json:"cmd"` // r (SELECT), a (INSERT), w (UPDATE), d (DELETE), * (ALL)
	Permissive bool     `json:"permissive"`
	Roles      []string `json:"roles"`
	Qual       string   `json:"qual,omitempty"`
	WithCheck  string   `json:"with_check,omitempty"`
}

// Trigger represents a non-internal pg_trigger entry.
type Trigger struct {
	Name       string `json:"name"`
	Enabled    string `json:"enabled"` // O (origin), D (disabled), R (replica), A (always)
	Definition string `json:"definition"`
}

// View represents a view or materialized view.
type View struct {
	OID             uint32   `json:"oid,omitempty"`
	Schema          string   `json:"schema"`
	Name            string   `json:"name"`
	RelKind         string   `json:"relkind"` // v, m
	Owner           string   `json:"owner,omitempty"`
	SecurityInvoker bool     `json:"security_invoker"`
	DefinitionHash  string   `json:"definition_hash"`
	Grants          []Grant  `json:"grants,omitempty"`
	RelOptions      []string `json:"reloptions,omitempty"`
}

func (v View) QualifiedName() string {
	return v.Schema + "." + v.Name
}

// EnumType represents a Postgres enum type and ordered labels.
type EnumType struct {
	Schema string   `json:"schema"`
	Name   string   `json:"name"`
	Labels []string `json:"labels"`
}

func (e EnumType) QualifiedName() string {
	return e.Schema + "." + e.Name
}

// Function represents a user-defined function/procedure in pg_proc.
type Function struct {
	Schema          string   `json:"schema"`
	Name            string   `json:"name"`
	IdentityArgs    string   `json:"identity_args"`
	Kind            string   `json:"kind"` // f, p, a, w
	SecurityDefiner bool     `json:"security_definer"`
	Owner           string   `json:"owner,omitempty"`
	OwnerSuperuser  bool     `json:"owner_superuser,omitempty"`
	OwnerBypassRLS  bool     `json:"owner_bypassrls,omitempty"`
	Volatile        string   `json:"volatile"` // i, s, v
	Config          []string `json:"config,omitempty"`
	BodyHash        string   `json:"body_hash"`
	Grants          []Grant  `json:"grants,omitempty"`
}

func (f Function) Signature() string {
	return f.Schema + "." + f.Name + "(" + f.IdentityArgs + ")"
}

// TableStats holds volatile counters from pg_stat_user_tables + pg_class.
type TableStats struct {
	OID             uint32     `json:"oid,omitempty"`
	Schema          string     `json:"schema"`
	Name            string     `json:"name"`
	RelTuples       int64      `json:"reltuples"`
	RelPages        int64      `json:"relpages"`
	LiveTup         int64      `json:"n_live_tup"`
	DeadTup         int64      `json:"n_dead_tup"`
	TupIns          int64      `json:"n_tup_ins"`
	TupUpd          int64      `json:"n_tup_upd"`
	TupDel          int64      `json:"n_tup_del"`
	ModSinceAnalyze int64      `json:"n_mod_since_analyze"`
	SeqScan         int64      `json:"seq_scan"`
	IdxScan         int64      `json:"idx_scan"`
	LastAutoAnalyze *time.Time `json:"last_autoanalyze,omitempty"`
	LastAnalyze     *time.Time `json:"last_analyze,omitempty"`
}

func (ts TableStats) QualifiedName() string {
	return ts.Schema + "." + ts.Name
}

// StatsSample is captured alongside a Snapshot for freshness/volume watch mode.
type StatsSample struct {
	CapturedAt      time.Time    `json:"captured_at"`
	InRecovery      bool         `json:"in_recovery"`
	PostmasterStart time.Time    `json:"postmaster_start_time,omitempty"`
	StatsReset      *time.Time   `json:"stats_reset,omitempty"`
	Tables          []TableStats `json:"tables"`
}

// Finding represents a single schema drift, RLS exposure, freshness, or SQL-check issue.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Kind     string   `json:"kind"`
	Severity Severity `json:"severity"`
	Object   string   `json:"object"`
	Message  string   `json:"message"`
	Before   string   `json:"before,omitempty"`
	After    string   `json:"after,omitempty"`
	Hint     string   `json:"hint,omitempty"`
	File     string   `json:"file,omitempty"`
	Line     int      `json:"line,omitempty"`
}
