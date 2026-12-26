#![doc = "Stateless read-only parsers for local coding-agent session stores."]

mod api;
mod error;
mod exclude;
mod hex;
mod model;
pub(crate) mod origin;
mod roots;
pub mod sources;
pub mod usage;

pub use api::{
    SessionList, SessionLookup, SessionRead, SessionTranscript, TAIL_CHECK_BYTES, TailCursor,
    TailRead, discover, discover_agent, find_session, list_sessions, locate_session,
    read_from_offset, read_from_offset_in, read_raw, read_session,
};
pub use error::{Error, Result};
pub use exclude::{ExclusionMatcher, ExclusionMatches, Exclusions};
pub use model::{
    Agent, Diagnostic, DiscoveryContext, Entry, EntryOrigin, Kind, Roots, SCHEMA_VERSION,
    Searchable, Session, SessionKey, Timestamp, TitleOrigin,
};
pub use roots::resolve_roots;
pub use sources::{Discovery, FileIdentity, Inventory, RawSession};
