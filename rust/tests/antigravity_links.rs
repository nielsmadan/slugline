use rusqlite::Connection;
use slugline::{
    Agent, DiscoveryContext, Exclusions, Inventory, SessionKey, resolve_roots,
    sources::{
        ConversationLinks, DiscoveryLookup, KnownSource, fingerprint_paths, source_for,
        sqlite::dependencies,
    },
};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

const NO_PARENT: &[u8] = b"";
const PARENT_MIDDLE: &[u8] = b"\x32\x06middle";
const PARENT_TOP: &[u8] = b"\x32\x03top";
/// In the future, so that a slow run cannot outlast it.
const JUST_NOW: Duration = Duration::from_secs(1 << 32);

#[derive(Default)]
struct Saved {
    links: BTreeMap<PathBuf, ConversationLinks>,
    new: RefCell<Vec<ConversationLinks>>,
}

impl DiscoveryLookup for Saved {
    fn known(&self, _: &str) -> Option<KnownSource> {
        None
    }
    fn known_links(&self, database: &Path) -> Option<ConversationLinks> {
        self.links.get(database).cloned()
    }
    fn wants_links(&self) -> bool {
        true
    }
    fn save_links(&self, links: ConversationLinks) {
        self.new.borrow_mut().push(links);
    }
}

impl Saved {
    fn new_ids(&self) -> Vec<String> {
        let new = self.new.borrow();
        new.iter().map(|links| links.key.id.clone()).collect()
    }

    fn stored(self) -> Self {
        let mut links = self.links;
        links.extend(
            self.new
                .into_inner()
                .into_iter()
                .map(|links| (links.database.clone(), links)),
        );
        Self {
            links,
            new: RefCell::default(),
        }
    }
}

struct Store {
    _home: tempfile::TempDir,
    ctx: DiscoveryContext,
}

impl Store {
    fn new(conversations: &[(&str, &[u8])]) -> Self {
        let home = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(home.path(), &BTreeMap::new()).unwrap(), 0)
            .with_indexing();
        let store = Self { _home: home, ctx };
        fs::create_dir_all(store.root().join("conversations")).unwrap();
        for (id, trajectory) in conversations {
            store
                .open(id)
                .execute_batch(
                    "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
                     CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB);",
                )
                .unwrap();
            store.link(id, trajectory);
        }
        store.index("");
        store.age();
        store
    }

    /// Links read right after a write are not saved.
    fn age(&self) {
        for file in fs::read_dir(self.root().join("conversations")).unwrap() {
            set_written(&file.unwrap().path(), Duration::ZERO);
        }
    }

    fn root(&self) -> &Path {
        &self.ctx.roots.antigravity_data
    }

    fn index(&self, rows: &str) {
        Connection::open(self.root().join("conversation_summaries.db"))
            .unwrap()
            .execute_batch(&format!(
                "CREATE TABLE IF NOT EXISTS conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);{rows}"
            ))
            .unwrap();
    }

    fn database(&self, id: &str) -> PathBuf {
        self.root().join(format!("conversations/{id}.db"))
    }

    fn open(&self, id: &str) -> Connection {
        Connection::open(self.database(id)).unwrap()
    }

    fn link(&self, id: &str, trajectory: &[u8]) {
        self.open(id)
            .execute(
                "INSERT OR REPLACE INTO trajectory_metadata_blob VALUES('main', ?1)",
                [trajectory],
            )
            .unwrap();
    }

    fn excluding(&self, listed: Exclusions) -> DiscoveryContext {
        self.ctx.clone().with_exclusions(listed)
    }

    fn discover(&self, listed: &str, saved: &Saved, wanted: Option<&str>) -> Inventory {
        self.discover_excluding(only(listed), saved, wanted)
    }

    /// Discovers with a new reader, as a new process would.
    fn discover_excluding(
        &self,
        listed: Exclusions,
        saved: &Saved,
        wanted: Option<&str>,
    ) -> Inventory {
        let ctx = self.excluding(listed);
        source_for(&ctx, Agent::Antigravity)
            .unwrap()
            .inventory(&ctx, Some(saved), wanted.map(key).as_ref())
            .unwrap()
    }

    fn visible(&self, listed: &str, saved: &Saved) -> Vec<String> {
        ids(&self.discover(listed, saved, None))
    }

    /// Replaces every database with a file that SQLite cannot read and keeps its links valid.
    fn make_unreadable(&self, saved: &mut Saved) {
        let databases = fs::read_dir(self.root().join("conversations")).unwrap();
        assert_eq!(saved.links.len(), databases.count());
        for links in saved.links.values_mut() {
            fs::write(&links.database, "not a database").unwrap();
            links.fingerprint = fingerprint_paths(&dependencies(&links.database)).unwrap();
        }
        assert_eq!(
            self.discover("other", &Saved::default(), None)
                .discovery
                .diagnostics
                .len(),
            saved.links.len()
        );
    }
}

fn set_written(path: &Path, since_epoch: Duration) {
    let file = fs::File::options().write(true).open(path).unwrap();
    file.set_modified(SystemTime::UNIX_EPOCH + since_epoch)
        .unwrap();
}

fn key(id: &str) -> SessionKey {
    SessionKey {
        agent: Agent::Antigravity,
        id: id.into(),
    }
}

fn only(id: &str) -> Exclusions {
    Exclusions::new(BTreeSet::from([key(id)]), []).unwrap()
}

fn ids(found: &Inventory) -> Vec<String> {
    assert_eq!(found.discovery.diagnostics, []);
    let sessions = &found.discovery.sessions;
    sessions.iter().map(|raw| raw.key.id.clone()).collect()
}

fn chain() -> Store {
    Store::new(&[
        ("leaf", PARENT_MIDDLE),
        ("middle", PARENT_TOP),
        ("top", NO_PARENT),
    ])
}

fn learned(store: &Store) -> Saved {
    let saved = Saved::default();
    store.discover("other", &saved, None);
    saved.stored()
}

#[test]
fn unchanged_databases_are_not_opened_with_saved_links() {
    let store = chain();
    let mut saved = learned(&store);
    store.make_unreadable(&mut saved);
    assert_eq!(store.visible("other", &saved), ["leaf", "middle", "top"]);
    assert_eq!(saved.new_ids(), [] as [&str; 0]);
}

#[test]
fn a_newly_listed_ancestor_hides_descendants_known_only_from_saved_links() {
    let store = Store::new(&[
        ("leaf", PARENT_MIDDLE),
        ("middle", PARENT_TOP),
        ("rooted", b"\x2a\x03top\x32\x07missing"),
        ("top", NO_PARENT),
    ]);
    let mut saved = learned(&store);
    store.make_unreadable(&mut saved);
    for (listed, visible) in [
        ("top", &[] as &[&str]),
        ("middle", &["rooted", "top"]),
        ("missing", &["leaf", "middle", "top"]),
    ] {
        assert_eq!(store.visible(listed, &saved), visible, "{listed}");
    }
}

#[test]
fn a_changed_database_is_read_again() {
    let store = Store::new(&[("leaf", NO_PARENT)]);
    let saved = learned(&store);
    store.link("leaf", PARENT_TOP);
    assert_eq!(store.visible("top", &saved), [] as [&str; 0]);
    store.age();
    store.discover("other", &saved, None);
    assert_eq!(saved.new.borrow()[0].parent, Some(key("top")));
}

#[test]
fn a_change_that_is_only_in_the_wal_is_read() {
    let store = Store::new(&[("leaf", NO_PARENT)]);
    let database = [store.database("leaf")];
    let writer = store.open("leaf");
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE extra(v);",
        )
        .unwrap();
    store.age();
    let saved = learned(&store);
    store.discover("other", &saved, None);
    assert_eq!(saved.new_ids(), [] as [&str; 0]);
    let before = fingerprint_paths(&database).unwrap();
    writer
        .execute("UPDATE trajectory_metadata_blob SET data=?1", [PARENT_TOP])
        .unwrap();
    assert_eq!(fingerprint_paths(&database).unwrap(), before);
    assert_eq!(store.visible("top", &saved), [] as [&str; 0]);
}

#[test]
fn links_that_do_not_fit_the_database_lead_to_a_read() {
    let store = Store::new(&[("leaf", PARENT_TOP)]);
    let mut saved = learned(&store);
    let links = saved.links.get_mut(&store.database("leaf")).unwrap();
    links.parent = None;
    links.version += 1;
    assert_eq!(store.visible("top", &saved), [] as [&str; 0]);
}

#[test]
fn a_readers_own_links_win_over_stored_ones() {
    let store = Store::new(&[("leaf", PARENT_TOP)]);
    let mut saved = learned(&store);
    saved.links.get_mut(&store.database("leaf")).unwrap().parent = None;
    let ctx = store.excluding(only("top"));
    let reader = source_for(&ctx, Agent::Antigravity).unwrap();
    assert!(reader.discover(&ctx).unwrap().sessions.is_empty());
    let found = reader.discover_with(&ctx, Some(&saved)).unwrap();
    assert!(found.sessions.is_empty());
}

#[test]
fn a_reader_does_not_save_links_it_was_given() {
    let store = chain();
    let saved = learned(&store);
    let ctx = store.excluding(only("other"));
    let reader = source_for(&ctx, Agent::Antigravity).unwrap();
    reader.discover(&ctx).unwrap();
    reader.discover_with(&ctx, Some(&saved)).unwrap();
    assert_eq!(saved.new_ids(), [] as [&str; 0]);
}

#[test]
fn a_reader_corrects_stored_links_that_differ_from_its_own() {
    let store = chain();
    let mut saved = learned(&store);
    saved.links.get_mut(&store.database("leaf")).unwrap().parent = None;
    let ctx = store.excluding(only("other"));
    let reader = source_for(&ctx, Agent::Antigravity).unwrap();
    reader.discover(&ctx).unwrap();
    reader.discover_with(&ctx, Some(&saved)).unwrap();
    assert_eq!(saved.new_ids(), ["leaf"]);
}

#[test]
fn links_read_right_after_a_write_to_the_wal_are_not_saved() {
    let store = Store::new(&[("free", NO_PARENT), ("leaf", NO_PARENT)]);
    let writer = store.open("leaf");
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE extra(v);",
        )
        .unwrap();
    store.age();
    set_written(&store.database("leaf").with_extension("db-wal"), JUST_NOW);
    let saved = Saved::default();
    store.discover("other", &saved, None);
    assert_eq!(saved.new_ids(), ["free"]);
}

#[test]
fn links_remembered_from_right_after_a_write_are_not_saved() {
    let store = Store::new(&[("free", NO_PARENT), ("leaf", NO_PARENT)]);
    set_written(&store.database("leaf"), JUST_NOW);
    let ctx = store.excluding(only("other"));
    let reader = source_for(&ctx, Agent::Antigravity).unwrap();
    reader.discover(&ctx).unwrap();
    let saved = Saved::default();
    reader.discover_with(&ctx, Some(&saved)).unwrap();
    assert_eq!(saved.new_ids(), ["free"]);
}

#[test]
fn stored_links_of_an_excluded_path_are_not_asked_for() {
    struct Refuses;
    impl DiscoveryLookup for Refuses {
        fn known(&self, _: &str) -> Option<KnownSource> {
            None
        }
        fn known_links(&self, database: &Path) -> Option<ConversationLinks> {
            panic!("asked for {}", database.display())
        }
    }
    let mut store = Store::new(&[("leaf", NO_PARENT)]);
    let archive = store.root().with_file_name("archive");
    fs::create_dir_all(archive.join("antigravity")).unwrap();
    let step = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"hi"}"#;
    fs::write(archive.join("antigravity/leaf.jsonl"), step).unwrap();
    store.ctx.roots.archive = Some(archive);
    let conversations = store.root().join("conversations");
    let ctx = store.excluding(Exclusions::new(BTreeSet::new(), [conversations]).unwrap());
    let found = source_for(&ctx, Agent::Antigravity)
        .unwrap()
        .discover_with(&ctx, Some(&Refuses))
        .unwrap();
    assert_eq!(found.sessions.len(), 1);
}

#[test]
fn a_parent_from_the_summaries_is_not_saved_as_the_databases_own() {
    let store = Store::new(&[("leaf", NO_PARENT)]);
    store.index("INSERT INTO conversation_summaries VALUES('leaf','top');");
    let saved = learned(&store);
    assert_eq!(saved.links[&store.database("leaf")].parent, None);
    assert_eq!(store.visible("top", &saved), [] as [&str; 0]);
}

#[test]
fn a_lookup_of_one_session_saves_the_links_of_its_ancestors() {
    let store = chain();
    let saved = Saved::default();
    let found = store.discover("other", &saved, Some("leaf"));
    assert_eq!(ids(&found), ["leaf"]);
    assert_eq!(saved.new_ids(), ["leaf", "middle", "top"]);
}

#[test]
fn links_that_involve_a_hidden_conversation_are_not_saved() {
    let store = Store::new(&[
        ("free", NO_PARENT),
        ("leaf", PARENT_MIDDLE),
        ("middle", PARENT_TOP),
        ("indirect", PARENT_MIDDLE),
        ("direct", PARENT_TOP),
        ("rooted", b"\x2a\x06middle"),
        ("top", NO_PARENT),
    ]);
    store.index("INSERT INTO conversation_summaries VALUES('indirect','free'),('direct','free');");
    let saved = Saved::default();
    assert_eq!(
        store.visible("top", &saved),
        ["direct", "free", "indirect", "rooted"]
    );
    assert_eq!(saved.new_ids(), ["free"]);
}

#[test]
fn a_parent_excluded_by_path_is_not_saved() {
    let store = chain();
    let saved = Saved::default();
    let listed = Exclusions::new(BTreeSet::new(), [store.database("top")]).unwrap();
    let found = store.discover_excluding(listed, &saved, None);
    assert_eq!(ids(&found), ["leaf", "middle"]);
    assert_eq!(saved.new_ids(), ["leaf"]);
}

#[test]
fn a_root_excluded_by_path_is_not_saved() {
    let store = Store::new(&[("leaf", b"\x2a\x03top\x32\x07missing")]);
    let saved = Saved::default();
    let export = store.root().join("conversations/top.pb");
    let listed = Exclusions::new(BTreeSet::new(), [export]).unwrap();
    let found = store.discover_excluding(listed, &saved, None);
    assert_eq!(ids(&found), ["leaf"]);
    assert_eq!(saved.new_ids(), [] as [&str; 0]);
}

#[test]
fn links_with_an_unreadable_ancestor_are_not_saved() {
    let store = Store::new(&[("leaf", PARENT_MIDDLE), ("middle", b"\x32\x06short")]);
    let saved = Saved::default();
    let found = store.discover("top", &saved, None);
    assert_eq!(found.discovery.diagnostics.len(), 2);
    assert_eq!(saved.new_ids(), [] as [&str; 0]);
}

#[test]
fn checking_what_may_be_saved_adds_no_exclusion_match() {
    let store = Store::new(&[("free", NO_PARENT), ("overridden", PARENT_TOP)]);
    store.index("INSERT INTO conversation_summaries VALUES('overridden','free');");
    let found = store.discover("top", &Saved::default(), None);
    assert_eq!(ids(&found), ["free", "overridden"]);
    assert!(!found.matches.left_out);
}

#[test]
fn links_are_passed_only_to_a_lookup_that_wants_them() {
    struct Sessions(Cell<usize>);
    impl DiscoveryLookup for Sessions {
        fn known(&self, _: &str) -> Option<KnownSource> {
            None
        }
        fn save_links(&self, _: ConversationLinks) {
            self.0.set(self.0.get() + 1);
        }
    }
    let store = chain();
    let ctx = store.excluding(only("other"));
    let sessions = Sessions(Cell::new(0));
    let reader = source_for(&ctx, Agent::Antigravity).unwrap();
    reader.discover_with(&ctx, Some(&sessions)).unwrap();
    assert_eq!(sessions.0.get(), 0);
}

#[test]
fn a_reader_saves_the_links_it_remembers_from_an_earlier_discovery() {
    let store = chain();
    let ctx = store.excluding(only("other"));
    let reader = source_for(&ctx, Agent::Antigravity).unwrap();
    reader.discover(&ctx).unwrap();
    let saved = Saved::default();
    reader.discover_with(&ctx, Some(&saved)).unwrap();
    assert_eq!(saved.new_ids(), ["leaf", "middle", "top"]);
}
