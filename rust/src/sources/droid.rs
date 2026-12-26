use super::{
    Discovery, DiscoveryLookup, Inventory, ParseObserver, ParseOptions, ParsedSession, RawSession,
    Source,
    jsonl::{self, FileReader},
};
use crate::{Agent, DiscoveryContext, Entry, Result, SessionKey};
use std::path::Path;

pub struct Droid(FileReader);

impl Droid {
    pub fn new(ctx: &DiscoveryContext) -> Self {
        Self(FileReader::new(Agent::Droid, ctx))
    }
}

impl Source for Droid {
    fn agent(&self) -> Agent {
        Agent::Droid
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
