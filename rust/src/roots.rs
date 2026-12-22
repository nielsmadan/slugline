use crate::{Result, Roots};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

pub fn resolve_roots(home: &Path, env: &BTreeMap<String, String>) -> Result<Roots> {
    let value = |name: &str| env.get(name).filter(|s| !s.is_empty()).map(PathBuf::from);
    let codex_home = value("CODEX_HOME").unwrap_or_else(|| home.join(".codex"));
    let xdg_data = value("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
    let cursor_value = |name: &str| {
        env.get(name)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    };
    let cursor_data = cursor_value("CURSOR_DATA_DIR").unwrap_or_else(|| home.join(".cursor"));
    let cursor_config = cursor_value("CURSOR_CONFIG_DIR")
        .or_else(|| cursor_value("XDG_CONFIG_HOME").map(|p| p.join("cursor")))
        .unwrap_or_else(|| home.join(".cursor"));
    let opencode_data = xdg_data.join("opencode");
    Ok(Roots {
        antigravity_data: value("ANTIGRAVITY_APP_DATA_DIR")
            .unwrap_or_else(|| home.join(".gemini/antigravity-cli")),
        claude_projects: value("SESSION_TRACKER_PROJECTS_DIR").unwrap_or_else(|| {
            value("CLAUDE_CONFIG_DIR")
                .unwrap_or_else(|| home.join(".claude"))
                .join("projects")
        }),
        codex_sessions: value("CODEX_SESSIONS_DIR").unwrap_or_else(|| codex_home.join("sessions")),
        codex_archived_sessions: codex_home.join("archived_sessions"),
        codex_session_index: value("CODEX_SESSIONS_DIR")
            .and_then(|p| p.parent().map(|p| p.join("session_index.jsonl")))
            .unwrap_or_else(|| codex_home.join("session_index.jsonl")),
        cursor_projects: cursor_data.join("projects"),
        cursor_chats: cursor_config.join("chats"),
        devin_sessions_db: value("DEVIN_SESSIONS_DIR")
            .unwrap_or_else(|| xdg_data.join("devin"))
            .join("cli/sessions.db"),
        droid_sessions: value("FACTORY_HOME_OVERRIDE")
            .unwrap_or_else(|| home.to_path_buf())
            .join(".factory/sessions"),
        opencode_db: opencode_data
            .join(value("OPENCODE_DB").unwrap_or_else(|| "opencode.db".into())),
        opencode_legacy_storage: opencode_data.join("storage"),
        pi_sessions: value("PI_SESSIONS_DIR")
            .or_else(|| value("PI_CODING_AGENT_SESSION_DIR"))
            .unwrap_or_else(|| {
                value("PI_CODING_AGENT_DIR")
                    .unwrap_or_else(|| home.join(".pi/agent"))
                    .join("sessions")
            }),
        archive: Some(xdg_data.join("ringleader/archive")),
    })
}

#[cfg(test)]
mod tests {
    use super::resolve_roots;
    use std::{collections::BTreeMap, path::Path};

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn defaults_live_under_home() {
        let home = Path::new("/h");
        let roots = resolve_roots(home, &BTreeMap::new()).unwrap();
        assert_eq!(roots.antigravity_data, home.join(".gemini/antigravity-cli"));
        assert_eq!(roots.claude_projects, home.join(".claude/projects"));
        assert_eq!(roots.codex_sessions, home.join(".codex/sessions"));
        assert_eq!(
            roots.codex_archived_sessions,
            home.join(".codex/archived_sessions")
        );
        assert_eq!(
            roots.codex_session_index,
            home.join(".codex/session_index.jsonl")
        );
        assert_eq!(roots.cursor_projects, home.join(".cursor/projects"));
        assert_eq!(roots.cursor_chats, home.join(".cursor/chats"));
        assert_eq!(
            roots.devin_sessions_db,
            home.join(".local/share/devin/cli/sessions.db")
        );
        assert_eq!(roots.droid_sessions, home.join(".factory/sessions"));
        assert_eq!(
            roots.opencode_db,
            home.join(".local/share/opencode/opencode.db")
        );
        assert_eq!(
            roots.opencode_legacy_storage,
            home.join(".local/share/opencode/storage")
        );
        assert_eq!(roots.pi_sessions, home.join(".pi/agent/sessions"));
        assert_eq!(
            roots.archive,
            Some(home.join(".local/share/ringleader/archive"))
        );
    }

    #[test]
    fn empty_values_are_ignored() {
        let home = Path::new("/h");
        let roots =
            resolve_roots(home, &env(&[("CODEX_HOME", ""), ("CURSOR_DATA_DIR", "  ")])).unwrap();
        assert_eq!(roots.codex_sessions, home.join(".codex/sessions"));
        assert_eq!(roots.cursor_projects, home.join(".cursor/projects"));
    }

    #[test]
    fn every_override_is_honoured() {
        let home = Path::new("/h");
        let roots = resolve_roots(
            home,
            &env(&[
                ("ANTIGRAVITY_APP_DATA_DIR", "/ag"),
                ("CLAUDE_CONFIG_DIR", "/c"),
                ("CODEX_HOME", "/x"),
                ("XDG_DATA_HOME", "/d"),
                ("CURSOR_DATA_DIR", "/cd"),
                ("XDG_CONFIG_HOME", "/xc"),
                ("DEVIN_SESSIONS_DIR", "/dv"),
                ("FACTORY_HOME_OVERRIDE", "/f"),
                ("OPENCODE_DB", "o.db"),
                ("PI_CODING_AGENT_DIR", "/p"),
            ]),
        )
        .unwrap();
        assert_eq!(roots.antigravity_data, Path::new("/ag"));
        assert_eq!(roots.claude_projects, Path::new("/c/projects"));
        assert_eq!(roots.codex_sessions, Path::new("/x/sessions"));
        assert_eq!(
            roots.codex_archived_sessions,
            Path::new("/x/archived_sessions")
        );
        assert_eq!(
            roots.codex_session_index,
            Path::new("/x/session_index.jsonl")
        );
        assert_eq!(roots.cursor_projects, Path::new("/cd/projects"));
        assert_eq!(roots.cursor_chats, Path::new("/xc/cursor/chats"));
        assert_eq!(roots.devin_sessions_db, Path::new("/dv/cli/sessions.db"));
        assert_eq!(roots.droid_sessions, Path::new("/f/.factory/sessions"));
        assert_eq!(roots.opencode_db, Path::new("/d/opencode/o.db"));
        assert_eq!(
            roots.opencode_legacy_storage,
            Path::new("/d/opencode/storage")
        );
        assert_eq!(roots.pi_sessions, Path::new("/p/sessions"));
        assert_eq!(
            roots.archive,
            Some(Path::new("/d/ringleader/archive").to_path_buf())
        );
    }

    #[test]
    fn specific_overrides_win() {
        let home = Path::new("/h");
        let roots = resolve_roots(
            home,
            &env(&[
                ("SESSION_TRACKER_PROJECTS_DIR", "/sp"),
                ("CLAUDE_CONFIG_DIR", "/c"),
                ("CODEX_HOME", "/x"),
                ("CODEX_SESSIONS_DIR", "/s/sessions"),
                ("CURSOR_CONFIG_DIR", "/cc"),
                ("XDG_CONFIG_HOME", "/xc"),
                ("PI_SESSIONS_DIR", "/ps"),
                ("PI_CODING_AGENT_SESSION_DIR", "/pa"),
            ]),
        )
        .unwrap();
        assert_eq!(roots.claude_projects, Path::new("/sp"));
        assert_eq!(roots.codex_sessions, Path::new("/s/sessions"));
        assert_eq!(
            roots.codex_session_index,
            Path::new("/s/session_index.jsonl")
        );
        assert_eq!(roots.cursor_chats, Path::new("/cc/chats"));
        assert_eq!(roots.pi_sessions, Path::new("/ps"));
        let alt = resolve_roots(home, &env(&[("PI_CODING_AGENT_SESSION_DIR", "/pa")])).unwrap();
        assert_eq!(alt.pi_sessions, Path::new("/pa"));
    }
}
