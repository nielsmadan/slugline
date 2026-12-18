PRAGMA journal_mode=WAL;

CREATE TABLE sessions(
    id TEXT PRIMARY KEY,
    working_directory TEXT,
    title TEXT,
    created_at INTEGER,
    last_activity_at INTEGER,
    main_chain_id INTEGER,
    hidden INTEGER
);

CREATE TABLE message_nodes(
    row_id INTEGER PRIMARY KEY,
    session_id TEXT,
    node_id INTEGER,
    parent_node_id INTEGER,
    chat_message TEXT,
    created_at INTEGER,
    metadata TEXT
);

CREATE TABLE subagent_heads(
    session_id TEXT,
    agent_id TEXT,
    chain_node_id INTEGER,
    updated_at INTEGER,
    PRIMARY KEY(session_id, agent_id)
) WITHOUT ROWID;
