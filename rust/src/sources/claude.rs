use super::{
    Discovery, DiscoveryLookup, Inventory, ParseObserver, ParseOptions, ParsedSession, RawSession,
    Source,
    jsonl::{self, FileReader},
};
use crate::{Agent, DiscoveryContext, Entry, Result, SessionKey};
use std::path::Path;

pub struct Claude(FileReader);

impl Claude {
    pub fn new(ctx: &DiscoveryContext) -> Self {
        Self(FileReader::new(Agent::Claude, ctx))
    }
}

impl Source for Claude {
    fn agent(&self) -> Agent {
        Agent::Claude
    }
    fn discover_with(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> Result<Discovery> {
        self.0.discover_with(ctx, lookup)
    }
    fn inventory(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
        key: Option<&SessionKey>,
    ) -> Result<Inventory> {
        self.0.inventory(ctx, lookup, key)
    }
    fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        self.0.parse(raw, options, observer, emit)
    }
    fn transcript<'a>(&self, raw: &'a RawSession) -> Option<&'a Path> {
        jsonl::transcript(raw)
    }
    fn drifted(&self, raw: &RawSession) -> bool {
        self.0.drifted(raw)
    }
}
