# Changelog

## 0.10.2 - 2027-01-02

### Fixes

- Reduce ExclusionMatcher syscalls and Antigravity FTS scans (#45)

## 0.10.1 - 2027-01-02

### Fixes

- Set recheck on Antigravity lineage failures under exclusions (#42)

## 0.10.0 - 2027-01-01

### Features

- Count Codex worker session usage (#38)
- Antigravity steps with cleared content are restored from exports or named as cleared (#37)

## 0.9.0 - 2027-01-01

### Features

- Discovery can reuse stored Antigravity parent links across processes (#36)

## 0.8.0 - 2026-12-29

### Features

- Report per-reason breakdown in Antigravity native diagnostics (#32)

### Fixes

- Reading large session databases is much faster on macOS (#31)

## 0.7.0 - 2026-12-29

### Features

- Report matched and unmatched exclusions in usage reads (#26)

### Fixes

- Apply the exclusion list the same way in transcript and usage reads (#25)
- Match exclusion paths much faster (#27)
- Skip listed Codex session index rows before reading titles (#28)
- Allow reading active Antigravity sessions during writes (#29)

## 0.6.1 - 2026-12-28

### Fixes

- Treat absent transcript stores as empty (#23)

## 0.6.0 - 2026-12-27

### Features

- Match a saved path against the exclusion list (#17)

### Fixes

- Read transcripts with plain messages faster (#18)
- Reuse cached sessions while other session IDs are excluded (#19)
- Keep usage from growing session files (#20)
- Include Claude workflow agents in usage reads
- Recover Antigravity conversation ancestry (#22)

## 0.5.0 - 2026-12-26

### Features

- Let transcript reads exclude sessions and recover sessions the readers missed (#16)

### Fixes

- Report a wrong Claude or Pi usage root as incomplete (#10)

## 0.4.0 - 2026-12-26

### Features

- Report record_timestamp_ms on record-scoped usage diagnostics (#6)
- Report parent and root session on usage facts (#9)

### Fixes

- Read paginated Codex subagent usage from start ordinal (#7)
- Skip non-model Antigravity planner responses in usage reader (#8)

## 0.3.0 - 2026-12-25

### Features

- Let the usage read skip listed sessions and paths
- Read Antigravity conversations from their native step databases

### Fixes

- Open usage root ancestors search-only on macOS so sandboxed reads under /Users work

## 0.2.0 - 2026-12-23

### Features

- Add Antigravity CLI session and usage support

## 0.1.0 - 2026-12-21

### Features

- Implement stateless slugline Rust library and conformance suite
- Add Python bindings over Rust core
- Add native session usage reader (#3)

### Fixes

- Make resume replacement test deterministic (#1)
