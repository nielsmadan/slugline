PRAGMA journal_mode=WAL;

CREATE TABLE session_v2(
    id TEXT PRIMARY KEY,
    project_id TEXT,
    workspace_id TEXT,
    parent_id TEXT,
    fork_session_id TEXT,
    fork_boundary TEXT,
    slug TEXT,
    directory TEXT,
    path TEXT,
    title TEXT,
    version TEXT,
    revert TEXT,
    time_created INTEGER,
    time_updated INTEGER,
    time_compacting INTEGER,
    time_archived INTEGER
);

CREATE TABLE session_message(
    id TEXT PRIMARY KEY,
    session_id TEXT,
    type TEXT,
    seq INTEGER,
    time_created INTEGER,
    time_updated INTEGER,
    data TEXT
);
CREATE UNIQUE INDEX session_message_session_seq ON session_message(session_id, seq);

CREATE TABLE session_part(
    message_id TEXT,
    session_id TEXT,
    ordinal INTEGER,
    type TEXT,
    call_id TEXT,
    time_created INTEGER,
    time_updated INTEGER,
    data TEXT,
    PRIMARY KEY(message_id, ordinal)
);
CREATE INDEX session_part_session_message ON session_part(session_id, message_id, ordinal);

CREATE TABLE kv(
    key TEXT PRIMARY KEY,
    value TEXT,
    time_created INTEGER,
    time_updated INTEGER
);

CREATE TABLE session(
    id TEXT PRIMARY KEY,
    directory TEXT,
    title TEXT,
    time_created INTEGER,
    time_updated INTEGER
);
