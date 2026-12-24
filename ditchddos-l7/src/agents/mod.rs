//! User-Agent sets. The built-in categories ship with the binary; custom sets live in
//! `agents/<category>/<name>.txt`, where a file can extend a built-in category or start a new one.
//! Every pattern of every category is matched in one pass per request.

mod normalize;
mod pattern;

pub use normalize::{
    AgentFormat, AgentSyntax, KeepWhere, MAX_PATTERNS_PER_SET, NormalizeOptions, Normalized,
    normalize,
};
pub use pattern::Pattern;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::{RegexSet, RegexSetBuilder};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use thiserror::Error;
use tracing::warn;

/// Bit order is fixed: a category's bit is its index here.
pub const BUILTIN: [&str; 7] = [
    "search_crawler",
    "seo",
    "ai_crawler",
    "malicious",
    "uptime_monitor",
    "tool",
    "other_bot",
];
pub const SEARCH_CRAWLER: usize = 0;
pub const SEO: usize = 1;
pub const AI_CRAWLER: usize = 2;
pub const MALICIOUS: usize = 3;
pub const UPTIME_MONITOR: usize = 4;
pub const TOOL: usize = 5;
pub const OTHER_BOT: usize = 6;

/// One bit each in [`AgentMatch`].
pub const MAX_CATEGORIES: usize = 64;
pub const MAX_CATEGORY_CHARS: usize = 32;
/// A longer User-Agent is judged by its start, which bounds the work an attacker can cause.
pub const MAX_AGENT_BYTES: usize = 1024;
pub const SET_SUFFIX: &str = "txt";

const BUILTIN_DATA: [&str; 7] = [
    include_str!("builtin/search_crawler.txt"),
    include_str!("builtin/seo.txt"),
    include_str!("builtin/ai_crawler.txt"),
    include_str!("builtin/malicious.txt"),
    include_str!("builtin/uptime_monitor.txt"),
    include_str!("builtin/tool.txt"),
    include_str!("builtin/other_bot.txt"),
];

/// Real browsers, some of them in apps. A pattern that matches one of them would stop ordinary
/// visitors, so it is left out of its set wherever it comes from. Kept in step with
/// `tools/agent_sets.py`.
pub const BROWSER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 OPR/115.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; 2201116SG Build/TKQ1.221114.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.6723.86 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (Android 14; Mobile; rv:132.0) Gecko/132.0 Firefox/132.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.6723.90 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/132.0 Mobile/15E148 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/480.0.0.40.109;FBBV/650000000;FBDV/iPhone15,2;FBMD/iPhone;FBSN/iOS;FBSV/17.5;FBSS/3;FBID/phone;FBLC/pl_PL;FBOP/5]",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240905.003; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.6723.86 Mobile Safari/537.36 Instagram 352.0.0.38.100 Android",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 YaBrowser/24.10.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; U; Android 13; pl-pl; Redmi Note 12 Build/TKQ1.221114.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/112.0.5615.136 Mobile Safari/537.36 XiaoMi/MiuiBrowser/14.15.0-gn",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) discord/1.0.9171 Chrome/128.0.6613.186 Electron/32.2.7 Safari/537.36",
    "Mozilla/5.0 (SMART-TV; Linux; Tizen 7.0) AppleWebKit/537.36 (KHTML, like Gecko) 7.0 TV Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
];

/// Whether the pattern alone would match one of [`BROWSER_AGENTS`], as the loader checks.
#[must_use]
pub fn matches_a_browser(pattern: &Pattern) -> bool {
    let entry = Entry {
        category: 0,
        set: 0,
        pattern: pattern.clone(),
    };
    Matcher::build(std::slice::from_ref(&entry)).is_ok_and(|matcher| {
        BROWSER_AGENTS.iter().any(|browser| {
            let mut hit = false;
            matcher.each_match(browser.as_bytes(), |_| hit = true);
            hit
        })
    })
}

/// The patterns that [`matches_a_browser`] holds for, in their order, from one matcher over all of
/// them. Patterns that the batch cannot compile are checked one at a time, as the single check does.
#[must_use]
pub fn browser_matching_patterns(patterns: &[Pattern]) -> Vec<&Pattern> {
    let mut entries: Vec<Entry> = patterns
        .iter()
        .enumerate()
        .map(|(index, pattern)| Entry {
            category: 0,
            set: index,
            pattern: pattern.clone(),
        })
        .collect();
    let mut alone = Vec::new();
    let matcher = loop {
        match Matcher::build(&entries) {
            Ok(matcher) => break matcher,
            Err(failed) => {
                let failed: std::collections::HashSet<usize> = failed.into_iter().collect();
                alone.extend(failed.iter().map(|&index| entries[index].set));
                entries = entries
                    .into_iter()
                    .enumerate()
                    .filter(|(index, _)| !failed.contains(index))
                    .map(|(_, entry)| entry)
                    .collect();
            }
        }
    };
    if matcher.literals.is_none() {
        alone.extend(
            matcher
                .literal_entries
                .iter()
                .map(|&(entry, _)| entries[entry].set),
        );
    }
    let mut hits: BTreeSet<usize> = browser_hits(&matcher)
        .into_iter()
        .map(|entry| entries[entry].set)
        .collect();
    hits.extend(
        alone
            .into_iter()
            .filter(|&index| matches_a_browser(&patterns[index])),
    );
    hits.into_iter().map(|index| &patterns[index]).collect()
}

fn browser_hits(matcher: &Matcher) -> BTreeSet<usize> {
    let mut hits = BTreeSet::new();
    for browser in BROWSER_AGENTS {
        matcher.each_match(browser.as_bytes(), |entry| {
            hits.insert(entry);
        });
    }
    hits
}

#[derive(Debug, Error)]
pub enum AgentSetError {
    #[error("failed to read `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("`{path}` is no valid category: {reason}")]
    Category { path: PathBuf, reason: String },
}

/// Lowercase letters, digits, `_` and `-`, starting with a letter or digit.
pub fn check_category(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= MAX_CATEGORY_CHARS
        && name
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(format!(
            "a category name is 1 to {MAX_CATEGORY_CHARS} lowercase letters, digits, `_` or `-`"
        ))
    }
}

/// The categories a User-Agent falls into, one bit each.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgentMatch(u64);

impl AgentMatch {
    #[cfg(test)]
    pub(crate) const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn has(self, bit: usize) -> bool {
        bit < MAX_CATEGORIES && self.0 & (1 << bit) != 0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn bits(self) -> impl Iterator<Item = usize> {
        (0..MAX_CATEGORIES).filter(move |bit| self.has(*bit))
    }
}

/// One set as loaded, for the panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentSetInfo {
    pub category: String,
    /// The file stem, or `builtin`.
    pub name: String,
    pub builtin: bool,
    #[serde(skip)]
    pub path: Option<PathBuf>,
    pub patterns: usize,
    /// Lines that did not parse.
    pub invalid: usize,
    /// Patterns that matched a browser in [`BROWSER_AGENTS`].
    pub browser_matches: usize,
}

/// One file read from disk, before compiling.
#[derive(Debug, Clone)]
pub struct LoadedAgentSet {
    pub info: AgentSetInfo,
    pub patterns: Vec<Pattern>,
}

#[derive(Debug, Clone)]
struct Entry {
    category: usize,
    set: usize,
    pattern: Pattern,
}

#[derive(Debug, Clone, Copy)]
enum Anchor {
    Anywhere,
    Start,
    End,
}

#[derive(Debug, Default)]
struct Matcher {
    exact: HashMap<Box<[u8]>, Vec<usize>, foldhash::fast::RandomState>,
    max_exact_len: usize,
    literals: Option<AhoCorasick>,
    literal_entries: Vec<(usize, Anchor)>,
    regexes: Option<RegexSet>,
    regex_entries: Vec<usize>,
}

impl Matcher {
    /// Entries that do not compile are returned, so that the caller can leave them out.
    fn build(entries: &[Entry]) -> Result<Self, Vec<usize>> {
        let mut matcher = Self::default();
        let mut needles: Vec<&[u8]> = Vec::new();
        let mut sources = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let (needle, anchor) = match &entry.pattern {
                Pattern::Exact(text) => {
                    matcher.max_exact_len = matcher.max_exact_len.max(text.len());
                    matcher
                        .exact
                        .entry(text.as_bytes().into())
                        .or_default()
                        .push(index);
                    continue;
                }
                Pattern::Contains(text) => (text, Anchor::Anywhere),
                Pattern::Prefix(text) => (text, Anchor::Start),
                Pattern::Suffix(text) => (text, Anchor::End),
                Pattern::Glob(_) | Pattern::Regex(_) => {
                    sources.push(entry.pattern.regex_source().unwrap_or_default());
                    matcher.regex_entries.push(index);
                    continue;
                }
            };
            needles.push(needle.as_bytes());
            matcher.literal_entries.push((index, anchor));
        }
        if !needles.is_empty() {
            matcher.literals = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&needles)
                .ok();
        }
        if !sources.is_empty() {
            match RegexSetBuilder::new(&sources)
                .case_insensitive(true)
                .size_limit(256 << 20)
                .dfa_size_limit(16 << 20)
                .build()
            {
                Ok(set) => matcher.regexes = Some(set),
                Err(_) => {
                    let failed = sources
                        .iter()
                        .zip(&matcher.regex_entries)
                        .filter(|(source, _)| {
                            regex::bytes::RegexBuilder::new(source)
                                .case_insensitive(true)
                                .size_limit(1 << 20)
                                .build()
                                .is_err()
                        })
                        .map(|(_, entry)| *entry)
                        .collect::<Vec<_>>();
                    return Err(if failed.is_empty() {
                        matcher.regex_entries.clone()
                    } else {
                        failed
                    });
                }
            }
        }
        Ok(matcher)
    }

    /// Calls `each` with every entry that matches.
    fn each_match(&self, agent: &[u8], mut each: impl FnMut(usize)) {
        let agent = &agent[..agent.len().min(MAX_AGENT_BYTES)];
        if agent.len() <= self.max_exact_len {
            let mut lower = [0u8; MAX_AGENT_BYTES];
            let lower = &mut lower[..agent.len()];
            lower.copy_from_slice(agent);
            lower.make_ascii_lowercase();
            if let Some(found) = self.exact.get(&*lower) {
                found.iter().copied().for_each(&mut each);
            }
        }
        if let Some(literals) = &self.literals {
            for found in literals.find_overlapping_iter(agent) {
                let (entry, anchor) = self.literal_entries[found.pattern().as_usize()];
                let holds = match anchor {
                    Anchor::Anywhere => true,
                    Anchor::Start => found.start() == 0,
                    Anchor::End => found.end() == agent.len(),
                };
                if holds {
                    each(entry);
                }
            }
        }
        if let Some(regexes) = &self.regexes {
            for found in regexes.matches(agent).iter() {
                each(self.regex_entries[found]);
            }
        }
    }
}

/// Patterns with the matcher built from them. Each entry's `set` indexes the snapshot's sets.
#[derive(Debug, Default)]
struct Compiled {
    entries: Vec<Entry>,
    matcher: Matcher,
}

impl Compiled {
    /// Patterns that do not compile or that match a browser are left out and counted on `sets`.
    fn new(mut entries: Vec<Entry>, sets: &mut [AgentSetInfo]) -> Self {
        let matcher = loop {
            match Matcher::build(&entries) {
                Ok(matcher) => break matcher,
                Err(failed) => {
                    for &index in &failed {
                        sets[entries[index].set].invalid += 1;
                    }
                    let failed: std::collections::HashSet<usize> = failed.into_iter().collect();
                    entries = entries
                        .into_iter()
                        .enumerate()
                        .filter(|(index, _)| !failed.contains(index))
                        .map(|(_, entry)| entry)
                        .collect();
                }
            }
        };
        let mut compiled = Self { entries, matcher };
        compiled.drop_browser_matches(sets);
        for entry in &compiled.entries {
            sets[entry.set].patterns += 1;
        }
        compiled
    }

    fn drop_browser_matches(&mut self, sets: &mut [AgentSetInfo]) {
        let hits = browser_hits(&self.matcher);
        if hits.is_empty() {
            return;
        }
        for &index in &hits {
            let entry = &self.entries[index];
            let set = &mut sets[entry.set];
            set.browser_matches += 1;
            warn!(
                category = %set.category,
                set = %set.name,
                pattern = %entry.pattern.line(),
                "Left out a User-Agent pattern that matches ordinary browsers"
            );
        }
        let entries = std::mem::take(&mut self.entries);
        self.entries = entries
            .into_iter()
            .enumerate()
            .filter(|(index, _)| !hits.contains(index))
            .map(|(_, entry)| entry)
            .collect();
        // Leaving entries out never makes a valid set invalid.
        self.matcher = Matcher::build(&self.entries).unwrap_or_default();
    }
}

/// Every category and every pattern. The built-in part is compiled once per process, so a reload
/// only compiles the sets read from files.
#[derive(Debug)]
pub struct AgentSnapshot {
    /// Unique per build, unlike the address, so a cached result never outlives its snapshot.
    id: u64,
    categories: Vec<String>,
    sets: Vec<AgentSetInfo>,
    builtin: Arc<Compiled>,
    files: Compiled,
}

static BUILTIN_PART: LazyLock<(Vec<AgentSetInfo>, Arc<Compiled>)> = LazyLock::new(|| {
    let mut sets = Vec::new();
    let mut entries = Vec::new();
    for (category, (name, data)) in BUILTIN.iter().zip(BUILTIN_DATA).enumerate() {
        let mut info = AgentSetInfo {
            category: (*name).to_owned(),
            name: "builtin".to_owned(),
            builtin: true,
            path: None,
            patterns: 0,
            invalid: 0,
            browser_matches: 0,
        };
        for line in data.lines() {
            match Pattern::parse(line) {
                Ok(Some(pattern)) => entries.push(Entry {
                    category,
                    set: category,
                    pattern,
                }),
                Ok(None) => {}
                Err(_) => info.invalid += 1,
            }
        }
        sets.push(info);
    }
    let compiled = Compiled::new(entries, &mut sets);
    (sets, Arc::new(compiled))
});

static NEXT_SNAPSHOT_ID: AtomicU64 = AtomicU64::new(0);

const CACHE_SLOTS: usize = 256;

struct Classified {
    snapshot: u64,
    hash: u64,
    agent: Box<[u8]>,
    found: AgentMatch,
}

struct ClassifyCache {
    hasher: foldhash::fast::RandomState,
    slots: Vec<Option<Classified>>,
}

thread_local! {
    /// Requests mostly repeat a few agents, and matching one costs about a microsecond.
    static CLASSIFIED: RefCell<ClassifyCache> = RefCell::new(ClassifyCache {
        hasher: foldhash::fast::RandomState::default(),
        slots: std::iter::repeat_with(|| None).take(CACHE_SLOTS).collect(),
    });
}

static BUILTIN_SNAPSHOT: LazyLock<Arc<AgentSnapshot>> =
    LazyLock::new(|| Arc::new(AgentSnapshot::build(Vec::new())));

impl AgentSnapshot {
    /// The built-in categories alone, for nodes and tests without a base directory.
    #[must_use]
    pub fn builtin() -> Arc<Self> {
        Arc::clone(&BUILTIN_SNAPSHOT)
    }

    #[must_use]
    pub fn builtin_ref() -> &'static Self {
        &BUILTIN_SNAPSHOT
    }

    /// Built-in sets first, then `files`. Patterns that do not compile or that match a browser are
    /// left out and counted on their set. So are the sets of categories past [`MAX_CATEGORIES`],
    /// because an error here would stop every reload of the IP sets and the next start of the node.
    #[must_use]
    pub fn build(files: Vec<LoadedAgentSet>) -> Self {
        let (builtin_sets, builtin) = &*BUILTIN_PART;
        let mut categories: Vec<String> = BUILTIN.iter().map(|name| (*name).to_owned()).collect();
        let mut sets = builtin_sets.clone();
        let mut entries = Vec::new();
        for mut set in files {
            let category = match categories
                .iter()
                .position(|name| *name == set.info.category)
            {
                Some(index) => index,
                None => {
                    if categories.len() == MAX_CATEGORIES {
                        tracing::warn!(
                            category = %set.info.category,
                            set = %set.info.name,
                            limit = MAX_CATEGORIES,
                            "Leaving out a User-Agent set: too many categories"
                        );
                        continue;
                    }
                    categories.push(set.info.category.clone());
                    categories.len() - 1
                }
            };
            let index = sets.len();
            entries.extend(set.patterns.drain(..).map(|pattern| Entry {
                category,
                set: index,
                pattern,
            }));
            set.info.patterns = 0;
            sets.push(set.info);
        }
        let files = Compiled::new(entries, &mut sets);
        Self {
            id: NEXT_SNAPSHOT_ID.fetch_add(1, Ordering::Relaxed),
            categories,
            sets,
            builtin: Arc::clone(builtin),
            files,
        }
    }

    fn each_match(&self, agent: &[u8], mut each: impl FnMut(&Entry)) {
        for part in [&*self.builtin, &self.files] {
            part.matcher
                .each_match(agent, |entry| each(&part.entries[entry]));
        }
    }

    #[must_use]
    pub fn classify(&self, agent: &[u8]) -> AgentMatch {
        let agent = &agent[..agent.len().min(MAX_AGENT_BYTES)];
        CLASSIFIED.with_borrow_mut(|cache| {
            let hash = cache.hasher.hash_one(agent);
            let slot = &mut cache.slots[(hash as usize) % CACHE_SLOTS];
            if let Some(cached) = slot
                && cached.snapshot == self.id
                && cached.hash == hash
                && *cached.agent == *agent
            {
                return cached.found;
            }
            let mut found = 0u64;
            self.each_match(agent, |entry| found |= 1 << entry.category);
            let found = AgentMatch(found);
            *slot = Some(Classified {
                snapshot: self.id,
                hash,
                agent: agent.into(),
                found,
            });
            found
        })
    }

    /// Each category the agent falls into, with the first pattern that put it there.
    #[must_use]
    pub fn explain(&self, agent: &[u8]) -> BTreeMap<String, String> {
        let mut first: BTreeMap<usize, String> = BTreeMap::new();
        self.each_match(agent, |entry| {
            first.entry(entry.category).or_insert_with(|| {
                let set = &self.sets[entry.set];
                format!("{} ({}/{})", entry.pattern.line(), set.category, set.name)
            });
        });
        first
            .into_iter()
            .map(|(category, pattern)| (self.categories[category].clone(), pattern))
            .collect()
    }

    #[must_use]
    pub fn bit(&self, category: &str) -> Option<usize> {
        self.categories.iter().position(|name| name == category)
    }

    #[must_use]
    pub fn has(&self, found: AgentMatch, category: &str) -> bool {
        !found.is_empty() && self.bit(category).is_some_and(|bit| found.has(bit))
    }

    pub fn names(&self, found: AgentMatch) -> impl Iterator<Item = &str> {
        found
            .bits()
            .filter_map(|bit| self.categories.get(bit).map(String::as_str))
    }

    #[must_use]
    pub fn categories(&self) -> &[String] {
        &self.categories
    }

    #[must_use]
    pub fn sets(&self) -> &[AgentSetInfo] {
        &self.sets
    }
}

/// `<dir>/<category>/<name>.txt`. Dot files are editor leftovers or partial downloads.
pub fn load_dir(dir: &Path) -> Result<Vec<LoadedAgentSet>, AgentSetError> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| AgentSetError::Io { path, source }
    };
    let mut loaded = Vec::new();
    let categories = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(loaded),
        Err(err) => return Err(io(dir)(err)),
    };
    let mut category_dirs = Vec::new();
    for entry in categories {
        let path = entry.map_err(io(dir))?.path();
        let hidden = path
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."));
        if path.is_dir() && !hidden {
            category_dirs.push(path);
        }
    }
    category_dirs.sort();
    for category_dir in category_dirs {
        let category = category_dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        check_category(&category).map_err(|reason| AgentSetError::Category {
            path: category_dir.clone(),
            reason,
        })?;
        let mut files = Vec::new();
        for entry in fs::read_dir(&category_dir).map_err(io(&category_dir))? {
            let path = entry.map_err(io(&category_dir))?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let is_set = path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case(SET_SUFFIX));
            if is_set && !name.starts_with('.') && !path.is_dir() {
                files.push(path);
            }
        }
        files.sort();
        for path in files {
            let text = fs::read(&path).map_err(io(&path))?;
            let mut info = AgentSetInfo {
                category: category.clone(),
                name: path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                builtin: false,
                path: Some(path.clone()),
                patterns: 0,
                invalid: 0,
                browser_matches: 0,
            };
            let mut patterns = Vec::new();
            for line in String::from_utf8_lossy(&text).lines() {
                match Pattern::parse(line) {
                    Ok(Some(pattern)) if patterns.len() < MAX_PATTERNS_PER_SET => {
                        patterns.push(pattern);
                    }
                    Ok(_) => {}
                    Err(_) => info.invalid += 1,
                }
            }
            loaded.push(LoadedAgentSet { info, patterns });
        }
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(category: &str, lines: &[&str]) -> LoadedAgentSet {
        LoadedAgentSet {
            info: AgentSetInfo {
                category: category.into(),
                name: "test".into(),
                builtin: false,
                path: None,
                patterns: 0,
                invalid: 0,
                browser_matches: 0,
            },
            patterns: lines
                .iter()
                .filter_map(|line| Pattern::parse(line).expect("valid"))
                .collect(),
        }
    }

    fn names(snapshot: &AgentSnapshot, agent: &str) -> Vec<String> {
        snapshot
            .names(snapshot.classify(agent.as_bytes()))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn the_built_in_sets_compile_whole_and_leave_browsers_alone() {
        for (name, data) in BUILTIN.iter().zip(BUILTIN_DATA) {
            for line in data.lines() {
                if let Err(err) = Pattern::parse(line) {
                    panic!("{name}: {line}: {err}");
                }
            }
        }
        let snapshot = AgentSnapshot::builtin();
        for set in snapshot.sets() {
            assert_eq!(
                set.invalid, 0,
                "{} has lines that do not compile",
                set.category
            );
            assert_eq!(set.browser_matches, 0, "{} matches a browser", set.category);
            assert!(set.patterns > 10, "{} is nearly empty", set.category);
        }
        for browser in BROWSER_AGENTS {
            assert!(
                snapshot.classify(browser.as_bytes()).is_empty(),
                "{browser}"
            );
        }
    }

    #[test]
    fn the_built_in_sets_sort_agents_into_their_categories() {
        let snapshot = AgentSnapshot::builtin();
        for (agent, category) in [
            (
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                "search_crawler",
            ),
            (
                "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
                "seo",
            ),
            (
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
                "ai_crawler",
            ),
            (
                "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
                "ai_crawler",
            ),
            ("sqlmap/1.8#stable (https://sqlmap.org)", "malicious"),
            (
                "Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
                "uptime_monitor",
            ),
            ("curl/8.5.0", "tool"),
            ("axios/1.7.2", "tool"),
            ("Go-http-client/1.1", "tool"),
            ("python-requests/2.32.3", "tool"),
        ] {
            assert!(
                names(&snapshot, agent).contains(&category.to_owned()),
                "{agent}: {:?}",
                names(&snapshot, agent)
            );
        }
    }

    #[test]
    fn lenient_bots_stay_out_of_the_strict_categories() {
        let snapshot = AgentSnapshot::builtin();
        for agent in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            "Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
            "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
        ] {
            let found = names(&snapshot, agent);
            for strict in ["malicious", "other_bot", "tool"] {
                assert!(!found.contains(&strict.to_owned()), "{agent}: {found:?}");
            }
        }
    }

    #[test]
    fn files_extend_built_in_categories_and_add_their_own() {
        let snapshot = AgentSnapshot::build(vec![
            set("tool", &["mytool/*"]),
            set("partners", &["*PartnerBot*", "re:^acme-[0-9]+$"]),
        ]);
        assert_eq!(names(&snapshot, "MyTool/2"), vec!["tool"]);
        assert_eq!(names(&snapshot, "x PartnerBot y"), vec!["partners"]);
        assert_eq!(names(&snapshot, "ACME-42"), vec!["partners"]);
        assert!(names(&snapshot, "acme-42x").is_empty());
        assert_eq!(snapshot.bit("partners"), Some(BUILTIN.len()));
        let explained = snapshot.explain(b"x partnerbot");
        assert_eq!(explained["partners"], "*partnerbot* (partners/test)");
    }

    #[test]
    fn a_pattern_that_matches_a_browser_is_left_out_of_its_set() {
        let snapshot =
            AgentSnapshot::build(vec![set("mine", &["*Chrome*", "*EvilBot*", "*Safari/*"])]);
        let mine = snapshot
            .sets()
            .iter()
            .find(|set| set.category == "mine")
            .expect("set");
        assert_eq!((mine.patterns, mine.browser_matches), (1, 2));
        assert_eq!(names(&snapshot, "EvilBot"), vec!["mine"]);
        assert!(names(&snapshot, BROWSER_AGENTS[0]).is_empty());
    }

    #[test]
    fn cached_results_match_uncached_ones_across_slot_reuse_and_snapshots() {
        let plain = AgentSnapshot::builtin();
        let custom = AgentSnapshot::build(vec![set("mine", &["*evilbot*", "exactbot"])]);
        let agents: Vec<String> = (0..4 * CACHE_SLOTS)
            .flat_map(|n| {
                [
                    format!("Mozilla/5.0 (X11; Linux x86_64) Chrome/{n}.0"),
                    format!("EvilBot/{n}"),
                    format!("curl/{n}"),
                ]
            })
            .chain(["exactbot".into(), "ExactBot".into(), "x".repeat(2000)])
            .collect();
        for _ in 0..2 {
            for agent in &agents {
                for snapshot in [&plain, &custom] {
                    let expected: Vec<String> =
                        snapshot.explain(agent.as_bytes()).into_keys().collect();
                    let mut found = names(snapshot, agent);
                    found.sort();
                    assert_eq!(found, expected, "{agent}");
                }
            }
        }
    }

    #[test]
    fn has_answers_for_known_unknown_and_empty_matches() {
        let snapshot = AgentSnapshot::builtin();
        let none = snapshot.classify(BROWSER_AGENTS[0].as_bytes());
        let curl = snapshot.classify(b"curl/8.5.0");
        assert!(none.is_empty());
        for category in BUILTIN.iter().copied().chain(["unknown", ""]) {
            assert!(!snapshot.has(none, category), "{category}");
        }
        assert!(snapshot.has(curl, "tool"));
        assert!(!snapshot.has(curl, "malicious"));
        assert!(!snapshot.has(curl, "unknown"));
    }

    #[test]
    fn exact_prefix_and_suffix_patterns_hold_only_where_they_are_anchored() {
        let snapshot = AgentSnapshot::build(vec![set("x", &["exactbot", "lib/*", "*-probe"])]);
        assert_eq!(names(&snapshot, "ExactBot"), vec!["x"]);
        assert!(names(&snapshot, "ExactBot/2").is_empty());
        assert_eq!(names(&snapshot, "lib/1.0"), vec!["x"]);
        assert!(names(&snapshot, "mylib/1.0").is_empty());
        assert_eq!(names(&snapshot, "health-probe"), vec!["x"]);
        assert!(names(&snapshot, "health-probe/2").is_empty());
    }

    #[test]
    fn a_single_pattern_is_checked_against_browsers() {
        let check =
            |line| matches_a_browser(&Pattern::parse(line).expect("valid").expect("pattern"));
        assert!(check("*chrome*"));
        assert!(check("re:Mozilla/5"));
        assert!(!check("*gptbot*"));
    }

    #[test]
    fn the_batch_browser_check_agrees_with_the_single_one() {
        let lines: Vec<String> = (0..300)
            .map(|n| match n % 5 {
                0 => format!("*bot{n}*"),
                1 => format!("lib{n}/*"),
                2 => format!("re:^crawler-{n}[0-9]+$"),
                3 => format!("tool{n}"),
                _ => format!("*spider{n}/*x*"),
            })
            .chain(
                [
                    "*chrome*",
                    "*chrome*",
                    "re:Mozilla/5",
                    "mozilla/*",
                    "*safari/537.36",
                    "*like gecko*",
                    "*gptbot*",
                    "mozilla/5.0 (windows nt 10.0; wow64; trident/7.0; rv:11.0) like gecko",
                    "*windows*nt*",
                ]
                .map(str::to_owned),
            )
            .collect();
        let patterns: Vec<Pattern> = lines
            .iter()
            .filter_map(|line| Pattern::parse(line).expect("valid"))
            .collect();
        let single: Vec<&Pattern> = patterns
            .iter()
            .filter(|pattern| matches_a_browser(pattern))
            .collect();
        assert_eq!(single.len(), 8);
        assert_eq!(browser_matching_patterns(&patterns), single);
        assert!(browser_matching_patterns(&[]).is_empty());
    }

    #[test]
    fn categories_past_the_limit_are_left_out_and_the_rest_still_load() {
        let snapshot = AgentSnapshot::build(
            (0..MAX_CATEGORIES)
                .map(|index| set(&format!("own{index:02}"), &[&format!("agent-{index:02}")]))
                .collect(),
        );

        assert_eq!(snapshot.categories().len(), MAX_CATEGORIES);
        assert_eq!(names(&snapshot, "agent-00"), ["own00"]);
        assert!(names(&snapshot, "agent-63").is_empty());
    }

    #[test]
    fn category_names_are_checked() {
        assert!(check_category("partners").is_ok());
        assert!(check_category("ai_crawler").is_ok());
        for bad in [
            "",
            "Partners",
            "-x",
            "a b",
            "../x",
            &"a".repeat(MAX_CATEGORY_CHARS + 1),
        ] {
            assert!(check_category(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sets_load_from_category_directories() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let dir = tmp.path();
        fs::create_dir_all(dir.join("partners")).expect("dir");
        fs::write(dir.join("partners/acme.txt"), "# acme\n*AcmeBot*\nre:(\n").expect("write");
        fs::write(dir.join("partners/.acme.txt.part"), "*Nope*\n").expect("write");
        let loaded = load_dir(dir).expect("loaded");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].info.category, "partners");
        assert_eq!(loaded[0].info.name, "acme");
        assert_eq!((loaded[0].patterns.len(), loaded[0].info.invalid), (1, 1));
    }
}
