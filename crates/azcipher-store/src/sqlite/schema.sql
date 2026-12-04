CREATE TABLE vault_objects (
    vault TEXT NOT NULL, object_type TEXT NOT NULL CHECK(object_type IN ('secret','key','certificate')),
    name TEXT NOT NULL COLLATE NOCASE,
    version TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence >= 0),
    current INTEGER NOT NULL CHECK(current IN (0,1)),
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
    attributes_json TEXT NOT NULL, tags_json TEXT,
    enabled INTEGER AS (coalesce(json_extract(attributes_json,'$.enabled'),1)),
    not_before INTEGER AS (json_extract(attributes_json,'$.nbf')),
    expires_at INTEGER AS (json_extract(attributes_json,'$.exp')),
    recovery_level TEXT NOT NULL, managed INTEGER NOT NULL, content_type TEXT, payload BLOB NOT NULL,
    PRIMARY KEY(vault,object_type,name,version), UNIQUE(vault,object_type,name,sequence)
);
CREATE UNIQUE INDEX one_current ON vault_objects(vault,object_type,name) WHERE current = 1;
CREATE INDEX object_family ON vault_objects(vault,name);
CREATE TABLE policies (
    vault TEXT NOT NULL, object_type TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE,
    policy BLOB NOT NULL, PRIMARY KEY(vault,object_type,name)
);
CREATE TABLE deleted_objects (
    vault TEXT NOT NULL, object_type TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE,
    deleted_at INTEGER NOT NULL, scheduled_purge_at INTEGER NOT NULL,
    recovery_id TEXT AS ('/deleted' || object_type || 's/' || name),
    snapshot BLOB NOT NULL, PRIMARY KEY(vault,object_type,name)
);
CREATE INDEX purge_deadlines ON deleted_objects(scheduled_purge_at);
CREATE TABLE cert_operations (
    vault TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE, record BLOB NOT NULL,
    status TEXT AS (json_extract(CAST(record AS TEXT),'$.status')),
    created_at INTEGER AS (json_extract(CAST(record AS TEXT),'$.created')),
    policy_json TEXT AS (json_extract(CAST(record AS TEXT),'$.policy')),
    csr TEXT AS (json_extract(CAST(record AS TEXT),'$.csr')),
    PRIMARY KEY(vault,name)
);
CREATE TABLE contacts (vault TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL);
CREATE TABLE issuers (
    vault TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE, record BLOB NOT NULL,
    PRIMARY KEY(vault,name)
);
