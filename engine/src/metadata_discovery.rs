//! Permission-filtered logical catalog discovery results.

pub const MAX_RELATIONS_PER_PAGE: usize = 128;
pub const MAX_SCHEMAS_PER_PAGE: usize = 128;
pub const MAX_COLUMNS_PER_PAGE: usize = 128;
pub const MAX_METADATA_PAGE_BYTES: usize = 1_048_576;
pub const SCHEMA_CURSOR_TOKEN_KIND: u8 = 1;
pub const RELATION_CURSOR_TOKEN_KIND: u8 = 2;
pub const COLUMN_CURSOR_TOKEN_KIND: u8 = 3;
pub const INFORMATION_SCHEMA_TABLES_CURSOR_TOKEN_KIND: u8 = 4;
pub const INFORMATION_SCHEMA_COLUMNS_CURSOR_TOKEN_KIND: u8 = 5;
pub const INFORMATION_SCHEMA_SCHEMA_ID: [u8; 16] = [
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 2,
];
pub const RELATION_HANDLE_TOKEN_KIND: u8 = 6;
pub const EXECUTOR_SCAN_CURSOR_TOKEN_KIND: u8 = 7;
pub const EXECUTOR_ROW_HANDLE_TOKEN_KIND: u8 = 8;
pub const PLANNING_TABLE_HANDLE_TOKEN_KIND: u8 = 9;
pub const MAX_RELATION_HANDLES: usize = 256;
/// Bounds `used_row_tokens`/`used_scan_tokens` (`HashSet<[u8; 16]>`) for the
/// life of one invocation. A full-table OLAP scan issues one handle per row
/// examined even when it never mutates or re-references them (e.g. a plain
/// aggregate), so this must cover a full fact-table scan, not just bounded
/// metadata/row discovery paging. 16 MiB-rows bounds worst-case memory for
/// the handle set itself to roughly 16_777_216 * 16 bytes = 256 MiB, well
/// within a large-analytical profile's multi-GiB memory budget.
pub const MAX_EXECUTOR_ROW_HANDLES: usize = 16_777_216;
pub const MAX_EXECUTOR_BATCH_CANDIDATES: usize = 1024;

/// One relation admitted by schema usage and a data grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleRelation {
    pub relation_id: [u8; 16],
    pub name: String,
}

/// Canonical scalar type spelling shared by metadata clients and control
/// responses.
pub fn scalar_type_name(scalar_type: crate::tuple::ScalarType) -> String {
    use crate::tuple::ScalarType;
    match scalar_type {
        ScalarType::Boolean => "boolean".to_owned(),
        ScalarType::SmallInt => "smallint".to_owned(),
        ScalarType::Integer => "integer".to_owned(),
        ScalarType::BigInt => "bigint".to_owned(),
        ScalarType::Decimal { precision, scale } => format!("decimal({precision},{scale})"),
        ScalarType::Text => "text".to_owned(),
        ScalarType::Varchar { max_chars } => format!("varchar({max_chars})"),
        ScalarType::Bytea => "bytea".to_owned(),
        ScalarType::Uuid => "uuid".to_owned(),
        ScalarType::Date => "date".to_owned(),
        ScalarType::TimestampTz => "timestamptz".to_owned(),
    }
}

/// Fixed public relations in the reserved information_schema namespace.
pub fn information_schema_relations() -> [VisibleRelation; 3] {
    [
        VisibleRelation {
            relation_id: [
                0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81,
                0x81, 1,
            ],
            name: "columns".to_owned(),
        },
        VisibleRelation {
            relation_id: [
                0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81,
                0x81, 2,
            ],
            name: "schemata".to_owned(),
        },
        VisibleRelation {
            relation_id: [
                0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81,
                0x81, 3,
            ],
            name: "tables".to_owned(),
        },
    ]
}

/// One declared column that is safe for the authorized caller to bind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleColumn {
    pub column_id: [u8; 16],
    pub name: String,
    pub ordinal: u32,
    pub scalar_type: crate::tuple::ScalarType,
    pub nullable: bool,
}

/// Logical index metadata returned only by an authenticated administrative
/// control read. Physical locators, roots, and key samples are omitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrativeIndex {
    pub index_id: [u8; 16],
    pub name: String,
    pub column_ids: Vec<[u8; 16]>,
    pub unique: bool,
}

/// Identity category used for one non-enumerating administrative name lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativeIdentityKind {
    User,
    Role,
    Either,
}

/// Constraint kinds exposed by administrative table description.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativeConstraintKind {
    NotNull,
    PrimaryKey,
    Unique,
    Check,
    ForeignKey,
}

impl AdministrativeConstraintKind {
    pub fn as_wire_name(self) -> &'static str {
        match self {
            Self::NotNull => "not_null",
            Self::PrimaryKey => "primary_key",
            Self::Unique => "unique",
            Self::Check => "check",
            Self::ForeignKey => "foreign_key",
        }
    }
}

/// Logical constraint metadata returned only by administrative control reads.
/// CHECK expression bodies are omitted; foreign-key target IDs are included
/// only when the caller can administratively discover the target schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrativeConstraint {
    pub constraint_id: [u8; 16],
    pub name: String,
    pub kind: AdministrativeConstraintKind,
    pub column_ids: Vec<[u8; 16]>,
    pub referenced_table_id: Option<[u8; 16]>,
    pub referenced_column_ids: Vec<[u8; 16]>,
}

/// Stable identifiers returned after scoped object-grant target and recipient
/// resolution succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdministrativeGrantIdentityResolution {
    pub schema_id: [u8; 16],
    pub object_id: [u8; 16],
    pub identity_id: [u8; 16],
}

/// Privilege names exposed by administrative grant descriptions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativeGrantPrivilege {
    Select,
    Insert,
    Update,
    Delete,
    References,
    Alter,
    Index,
    ManagePolicies,
    ManageGrants,
}

impl AdministrativeGrantPrivilege {
    pub fn as_wire_name(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::Insert => "insert",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::References => "references",
            Self::Alter => "alter",
            Self::Index => "index",
            Self::ManagePolicies => "manage_policies",
            Self::ManageGrants => "manage_grants",
        }
    }
}

/// Target scope for one direct object grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativeGrantTargetScope {
    Object,
    Column,
}

impl AdministrativeGrantTargetScope {
    pub fn as_wire_name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Column => "column",
        }
    }
}

/// One direct table or column grant, including its grantor provenance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrativeGrant {
    pub grantee_id: [u8; 16],
    pub grantor_id: [u8; 16],
    pub privilege: AdministrativeGrantPrivilege,
    pub target_scope: AdministrativeGrantTargetScope,
    pub target_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativePolicyKind {
    Row,
    Cell,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativePolicyOperation {
    Select,
    Insert,
    Update,
    Delete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativePolicyEffect {
    Allow,
    Restrict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativePolicyRecipientKind {
    User,
    Role,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrativePolicyRecipient {
    pub kind: AdministrativePolicyRecipientKind,
    pub principal_id: [u8; 16],
}

/// Secret-free administrative policy summary. Recipient IDs are `None` for
/// schema owners because those principal endpoints may be outside their scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrativePolicy {
    pub policy_id: [u8; 16],
    pub kind: AdministrativePolicyKind,
    pub operation: AdministrativePolicyOperation,
    pub effect: AdministrativePolicyEffect,
    pub column_ids: Vec<[u8; 16]>,
    pub recipients: Option<Vec<AdministrativePolicyRecipient>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrativeDependencyKind {
    OwnedChild,
    ExpressionReference,
    ForeignKeyTarget,
    BackingIndex,
    Authority,
}

impl AdministrativeDependencyKind {
    pub fn as_wire_name(self) -> &'static str {
        match self {
            Self::OwnedChild => "owned_child",
            Self::ExpressionReference => "expression_reference",
            Self::ForeignKeyTarget => "foreign_key_target",
            Self::BackingIndex => "backing_index",
            Self::Authority => "authority",
        }
    }
}

/// One direct dependency edge with both endpoints administratively visible.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrativeDependency {
    pub dependent_id: [u8; 16],
    pub referenced_id: [u8; 16],
    pub kind: AdministrativeDependencyKind,
}

/// The declared column shape of one discoverable relation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleRelationSchema {
    pub relation_id: [u8; 16],
    pub columns: Vec<VisibleColumn>,
}

/// An exact-name resolution result containing only an independently
/// authorized relation and its declared shape.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedRelationDescription {
    pub relation_id: [u8; 16],
    pub name: String,
    pub columns: Vec<VisibleColumn>,
}

/// Authorized relation metadata paired with stable invocation-snapshot
/// catalog identity for optimizer binding. It is not an executor capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedPlanRelation {
    pub schema_id: [u8; 16],
    pub schema_version: u64,
    pub table_epoch: u64,
    pub relation: AuthorizedRelationDescription,
    /// Unique equality paths whose key cells are statically readable under
    /// this invocation's pinned authorization projection.
    pub unique_access_paths: Vec<AuthorizedUniqueAccessPath>,
    /// Non-unique index paths whose key cells are statically readable under
    /// this invocation's pinned authorization projection. They can guide
    /// range scans but never point probes.
    pub range_access_paths: Vec<AuthorizedRangeAccessPath>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedUniqueAccessPath {
    pub index_id: [u8; 16],
    pub column_ids: Vec<[u8; 16]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedRangeAccessPath {
    pub index_id: [u8; 16],
    pub column_ids: Vec<[u8; 16]>,
}

/// Opaque relation reference owned by one executor metadata connection.
/// Possession identifies a previously resolved name but does not authorize a
/// row read; the connection rechecks pinned catalog authority on use.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedRelationHandle {
    pub(crate) token: [u8; 16],
}

/// Opaque planning reference owned by one planner metadata connection. It
/// conveys no row access and cannot be used by the executor protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningTableHandle {
    pub(crate) token: [u8; 16],
}

impl PlanningTableHandle {
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != PLANNING_TABLE_HANDLE_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

impl ResolvedRelationHandle {
    /// Encode the connection-local handle for its bounded IPC payload.
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    /// Decode the fixed-width opaque handle representation.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != RELATION_HANDLE_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

/// Opaque continuation owned by one executor metadata connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutorScanCursor {
    pub(crate) token: [u8; 16],
}

impl ExecutorScanCursor {
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != EXECUTOR_SCAN_CURSOR_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

/// Opaque visible-row reference owned by one executor metadata connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutorRowHandle {
    pub(crate) token: [u8; 16],
}

impl ExecutorRowHandle {
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != EXECUTOR_ROW_HANDLE_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

/// Opaque continuation for column descriptions in one invocation snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColumnScanCursor {
    pub(crate) token: [u8; 16],
}

impl ColumnScanCursor {
    /// Encode the cursor for the bounded IPC payload.
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    /// Decode a cursor token from its fixed-width wire form.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != COLUMN_CURSOR_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

/// One bounded page of declared columns for a discoverable relation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleColumnPage {
    pub relation_id: [u8; 16],
    pub columns: Vec<VisibleColumn>,
    pub continuation: Option<ColumnScanCursor>,
}

/// One schema visible through USAGE or the reserved public namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleSchema {
    pub schema_id: [u8; 16],
    pub name: String,
}

/// Opaque continuation for schema discovery in one invocation snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchemaScanCursor {
    pub(crate) token: [u8; 16],
}

impl SchemaScanCursor {
    /// Encode the cursor for the bounded IPC payload.
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    /// Decode a cursor token from its fixed-width wire form.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != SCHEMA_CURSOR_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

/// One bounded page of visible schemas.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleSchemaPage {
    pub schemas: Vec<VisibleSchema>,
    pub continuation: Option<SchemaScanCursor>,
}

/// One row exposed by the read-only `information_schema.schemata` relation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaSchemataRow {
    pub schema_name: String,
}

/// One bounded page from `information_schema.schemata`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaSchemataPage {
    pub rows: Vec<InformationSchemaSchemataRow>,
    pub continuation: Option<SchemaScanCursor>,
}

/// One table row exposed for an authorized schema by `information_schema.tables`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaTableRow {
    pub table_schema: String,
    pub table_name: String,
    pub table_type: String,
}

/// One bounded schema-scoped page from `information_schema.tables`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaTablesPage {
    pub rows: Vec<InformationSchemaTableRow>,
    pub continuation: Option<RelationScanCursor>,
}

/// Opaque continuation for a scan across all visible schemas' tables.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaTablesCursor {
    pub(crate) token: [u8; 16],
}

impl InformationSchemaTablesCursor {
    /// Encode the cursor for the bounded IPC payload.
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    /// Decode a cursor token from its fixed-width wire form.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != INFORMATION_SCHEMA_TABLES_CURSOR_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

/// One bounded page across all schemas visible through schema USAGE.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaTablesScanPage {
    pub rows: Vec<InformationSchemaTableRow>,
    pub continuation: Option<InformationSchemaTablesCursor>,
}

/// One declared column row exposed by `information_schema.columns`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaColumnRow {
    pub table_schema: String,
    pub table_name: String,
    pub column_name: String,
    pub ordinal_position: u32,
    pub data_type: String,
    pub is_nullable: String,
    pub character_maximum_length: Option<u32>,
    pub numeric_precision: Option<u32>,
    pub numeric_scale: Option<u32>,
}

/// One bounded relation-scoped page from `information_schema.columns`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaColumnsPage {
    pub rows: Vec<InformationSchemaColumnRow>,
    pub continuation: Option<ColumnScanCursor>,
}

/// Opaque continuation for a scan across all visible relations' columns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaColumnsCursor {
    pub(crate) token: [u8; 16],
}

impl InformationSchemaColumnsCursor {
    /// Encode the cursor for the bounded IPC payload.
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    /// Decode a cursor token from its fixed-width wire form.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != INFORMATION_SCHEMA_COLUMNS_CURSOR_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

/// One bounded page across all schema-authorized relations' columns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationSchemaColumnsScanPage {
    pub rows: Vec<InformationSchemaColumnRow>,
    pub continuation: Option<InformationSchemaColumnsCursor>,
}

/// Opaque continuation for relation discovery in one invocation snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationScanCursor {
    pub(crate) token: [u8; 16],
}

impl RelationScanCursor {
    /// Encode the cursor for the bounded IPC payload.
    pub fn to_bytes(&self) -> [u8; 16] {
        self.token
    }

    /// Decode a cursor token from its fixed-width wire form.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 || bytes[0] != RELATION_CURSOR_TOKEN_KIND {
            return None;
        }
        Some(Self {
            token: bytes.try_into().ok()?,
        })
    }
}

/// One bounded page of visible relations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleRelationPage {
    pub relations: Vec<VisibleRelation>,
    pub continuation: Option<RelationScanCursor>,
}
