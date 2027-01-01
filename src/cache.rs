use crate::parse::{DeclaredSymbol, TestCase};
use crate::report::Finding;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CACHE_SCHEMA_VERSION: u32 = 6;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn cache_path(root: &Path) -> PathBuf {
    root.join(".keenrule").join("cache.json")
}

/// Fast, deterministic 64-bit FNV-1a hash with zero external dependencies.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_OFFSET_BASIS;
    fnv1a_update(&mut hash, bytes);
    hash
}

fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(FNV1A_PRIME);
    }
}

/// Fingerprints Keenrule's version, cache schema version, and serialized config/registry signature
/// so upgrades or `.keenrule.toml` edits automatically invalidate stale cache entries.
pub fn config_fingerprint(config_toml_or_serialized: &str) -> u64 {
    let mut hash = FNV1A_OFFSET_BASIS;
    fnv1a_update(&mut hash, env!("CARGO_PKG_VERSION").as_bytes());
    fnv1a_update(&mut hash, &[0]);
    fnv1a_update(&mut hash, &CACHE_SCHEMA_VERSION.to_le_bytes());
    fnv1a_update(&mut hash, &[0]);
    fnv1a_update(&mut hash, config_toml_or_serialized.as_bytes());
    hash
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedTestCase {
    pub name: String,
    pub line: usize,
    pub skipped: bool,
    pub has_assertion: bool,
    pub tautological_only: bool,
}

impl From<&TestCase> for CachedTestCase {
    fn from(tc: &TestCase) -> Self {
        Self {
            name: tc.name.clone(),
            line: tc.line,
            skipped: tc.skipped,
            has_assertion: tc.has_assertion,
            tautological_only: tc.tautological_only,
        }
    }
}

impl From<&CachedTestCase> for TestCase {
    fn from(tc: &CachedTestCase) -> Self {
        Self {
            name: tc.name.clone(),
            line: tc.line,
            skipped: tc.skipped,
            has_assertion: tc.has_assertion,
            tautological_only: tc.tautological_only,
            body: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedDecl {
    pub name: String,
    pub line: usize,
    pub is_entrypoint: bool,
    pub is_test: bool,
    pub is_ignored: bool,
}

impl From<&DeclaredSymbol> for CachedDecl {
    fn from(d: &DeclaredSymbol) -> Self {
        Self {
            name: d.name.clone(),
            line: d.line,
            is_entrypoint: d.is_entrypoint,
            is_test: d.is_test,
            is_ignored: d.is_ignored,
        }
    }
}

impl From<&CachedDecl> for DeclaredSymbol {
    fn from(d: &CachedDecl) -> Self {
        Self {
            name: d.name.clone(),
            line: d.line,
            is_entrypoint: d.is_entrypoint,
            is_test: d.is_test,
            is_ignored: d.is_ignored,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileEntry {
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub size: u64,
    pub content_hash: u64,
    pub lang_id: String,
    pub is_generated: bool,
    pub decls: Vec<CachedDecl>,
    pub ident_counts: HashMap<String, usize>,
    pub tests: Vec<CachedTestCase>,
    pub asserting_helpers: Vec<String>,
    pub secret_findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCache {
    pub schema_version: u32,
    pub keenrule_version: String,
    pub config_fingerprint: u64,
    pub files: HashMap<String, CachedFileEntry>,
}

impl ScanCache {
    pub fn empty(config_fingerprint: u64) -> Self {
        Self {
            schema_version: CACHE_SCHEMA_VERSION,
            keenrule_version: env!("CARGO_PKG_VERSION").to_string(),
            config_fingerprint,
            files: HashMap::new(),
        }
    }

    /// Loads the cache from `path`, falling back to an empty cache on any read, parse,
    /// schema, Keenrule version, or config fingerprint mismatch so scans never fail on cache issues.
    pub fn load(path: &Path, config_fingerprint: u64) -> Self {
        let Ok(bytes) = fs::read(path) else {
            return Self::empty(config_fingerprint);
        };
        let Ok(cache) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::empty(config_fingerprint);
        };
        if cache.schema_version != CACHE_SCHEMA_VERSION
            || cache.keenrule_version != env!("CARGO_PKG_VERSION")
            || cache.config_fingerprint != config_fingerprint
        {
            return Self::empty(config_fingerprint);
        }
        cache
    }

    /// Returns `(mtime_secs, mtime_nanos, size)` for `abs_path`.
    pub fn file_meta(abs_path: &Path) -> Option<(u64, u32, u64)> {
        let meta = fs::metadata(abs_path).ok()?;
        let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        Some((modified.as_secs(), modified.subsec_nanos(), meta.len()))
    }

    /// Fast O(1) hit when modification time, byte size, and language ID all match.
    pub fn get_fresh(
        &self,
        rel_path: &str,
        lang_id: &str,
        meta: (u64, u32, u64),
    ) -> Option<&CachedFileEntry> {
        self.files.get(rel_path).filter(|e| {
            e.lang_id == lang_id
                && e.mtime_secs == meta.0
                && e.mtime_nanos == meta.1
                && e.size == meta.2
        })
    }

    /// Secondary O(1) hit when mtime moved (e.g. git checkout) but file bytes and language match.
    pub fn get_by_hash(
        &self,
        rel_path: &str,
        lang_id: &str,
        content_hash: u64,
    ) -> Option<&CachedFileEntry> {
        self.files
            .get(rel_path)
            .filter(|e| e.lang_id == lang_id && e.content_hash == content_hash)
    }

    pub fn insert(&mut self, rel_path: String, entry: CachedFileEntry) {
        self.files.insert(rel_path, entry);
    }

    pub fn prune_missing(&mut self, live_rel_paths: &HashSet<String>) {
        self.files.retain(|k, _| live_rel_paths.contains(k));
    }

    /// Atomically writes the cache to `path` via a sibling temp file + rename and creates
    /// `.gitignore` (`*\n`) inside the cache directory if one does not already exist.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(dir) = parent {
            fs::create_dir_all(dir)
                .map_err(|e| format!("failed to create cache directory {}: {e}", dir.display()))?;
            ensure_gitignore(dir)?;
        }

        // Compact JSON keeps reads/writes fast on 10k-100k file monorepos.
        let bytes = serde_json::to_vec(self)
            .map_err(|e| format!("failed to serialize cache: {e}"))?;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_dir = parent.unwrap_or_else(|| Path::new("."));
        let tmp_path = tmp_dir.join(format!(
            ".cache.json.tmp.{}.{nanos}_{seq}",
            std::process::id()
        ));

        if let Err(e) = write_new_file(&tmp_path, &bytes) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to write temp cache {}: {e}",
                tmp_path.display()
            ));
        }

        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to replace cache {}: {e}", path.display()));
        }

        Ok(())
    }
}

fn write_new_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)
}

fn ensure_gitignore(dir: &Path) -> Result<(), String> {
    let gitignore = dir.join(".gitignore");
    match write_new_file(&gitignore, b"*\n") {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("failed to write {}: {e}", gitignore.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Severity;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "keenrule-cache-test-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn sample_entry(lang_id: &str, mtime: (u64, u32, u64), content_hash: u64) -> CachedFileEntry {
        CachedFileEntry {
            mtime_secs: mtime.0,
            mtime_nanos: mtime.1,
            size: mtime.2,
            content_hash,
            lang_id: lang_id.to_string(),
            is_generated: false,
            decls: vec![CachedDecl {
                name: "compute".to_string(),
                line: 3,
                is_entrypoint: false,
                is_test: false,
                is_ignored: false,
            }],
            ident_counts: HashMap::from([("compute".to_string(), 2)]),
            tests: vec![CachedTestCase {
                name: "test_compute".to_string(),
                line: 10,
                skipped: false,
                has_assertion: true,
                tautological_only: false,
            }],
            asserting_helpers: vec!["check_ok".to_string()],
            secret_findings: vec![Finding {
                code: "KEEN006".to_string(),
                check: "no-secrets".to_string(),
                severity: Severity::Error,
                language: Some(lang_id.to_string()),
                file: "src/lib.rs".to_string(),
                line: Some(12),
                symbol: None,
                message: "possible secret".to_string(),
                fix: "remove secret".to_string(),
                docs_url: None,
            }],
        }
    }

    #[test]
    fn round_trip_save_load_and_gitignore() {
        let root = unique_temp_dir("roundtrip");
        let path = cache_path(&root);
        let fp = config_fingerprint("checks = ['dead-code']");

        let mut cache = ScanCache::empty(fp);
        cache.insert(
            "src/lib.rs".to_string(),
            sample_entry("rust", (100, 200, 300), fnv1a_64(b"fn compute() {}")),
        );
        cache.save(&path).expect("save cache");

        let gitignore_path = root.join(".keenrule").join(".gitignore");
        assert_eq!(
            fs::read_to_string(&gitignore_path).expect("read .gitignore"),
            "*\n"
        );

        let loaded = ScanCache::load(&path, fp);
        assert_eq!(loaded.schema_version, CACHE_SCHEMA_VERSION);
        assert_eq!(loaded.keenrule_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(loaded.config_fingerprint, fp);
        let entry = loaded.files.get("src/lib.rs").expect("cached entry");
        assert_eq!(entry.lang_id, "rust");
        assert_eq!(entry.decls.len(), 1);
        assert_eq!(entry.decls[0].name, "compute");
        assert_eq!(entry.ident_counts.get("compute"), Some(&2));
        assert_eq!(entry.tests.len(), 1);
        assert_eq!(entry.tests[0].name, "test_compute");
        assert_eq!(entry.asserting_helpers, vec!["check_ok".to_string()]);
        assert_eq!(entry.secret_findings.len(), 1);
        assert_eq!(entry.secret_findings[0].code, "KEEN006");

        // Existing .gitignore must not be overwritten by subsequent saves.
        fs::write(&gitignore_path, "cache.json\n").expect("customize .gitignore");
        cache.save(&path).expect("resave cache");
        assert_eq!(
            fs::read_to_string(&gitignore_path).expect("read custom .gitignore"),
            "cache.json\n"
        );

        // No sibling temp files should remain after atomic rename.
        let leftover_tmp = fs::read_dir(root.join(".keenrule"))
            .expect("read .keenrule dir")
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
        assert!(!leftover_tmp);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_or_missing_cache_falls_back_to_empty() {
        let root = unique_temp_dir("corrupt");
        let path = cache_path(&root);
        let fp = config_fingerprint("default");

        let missing = ScanCache::load(&path, fp);
        assert!(missing.files.is_empty());
        assert_eq!(missing.config_fingerprint, fp);

        fs::create_dir_all(path.parent().expect("parent")).expect("create .keenrule");
        fs::write(&path, "{not valid json").expect("write corrupt cache");

        let corrupt = ScanCache::load(&path, fp);
        assert!(corrupt.files.is_empty());
        assert_eq!(corrupt.schema_version, CACHE_SCHEMA_VERSION);
        assert_eq!(corrupt.config_fingerprint, fp);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn invalidates_on_fingerprint_schema_or_keenrule_version_mismatch() {
        let root = unique_temp_dir("invalidate");
        let path = cache_path(&root);
        let fp = config_fingerprint("v1");
        let other_fp = config_fingerprint("v2");
        assert_ne!(fp, other_fp);

        let mut cache = ScanCache::empty(fp);
        cache.insert("a.rs".to_string(), sample_entry("rust", (1, 2, 3), 42));
        cache.save(&path).expect("save cache");

        assert!(ScanCache::load(&path, other_fp).files.is_empty());

        let mut wrong_schema = cache.clone();
        wrong_schema.schema_version = CACHE_SCHEMA_VERSION + 1;
        wrong_schema.save(&path).expect("save wrong schema");
        assert!(ScanCache::load(&path, fp).files.is_empty());

        let mut wrong_keenrule = cache;
        wrong_keenrule.keenrule_version = "0.0.0-old".to_string();
        wrong_keenrule.save(&path).expect("save wrong keenrule version");
        assert!(ScanCache::load(&path, fp).files.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn get_fresh_and_get_by_hash_hits_and_misses() {
        let hash = fnv1a_64(b"fn hello() {}");
        let mut cache = ScanCache::empty(config_fingerprint("cfg"));
        cache.insert(
            "src/hello.rs".to_string(),
            sample_entry("rust", (10, 500, 128), hash),
        );

        assert!(cache.get_fresh("src/hello.rs", "rust", (10, 500, 128)).is_some());
        assert!(cache.get_fresh("src/hello.rs", "python", (10, 500, 128)).is_none());
        assert!(cache.get_fresh("src/hello.rs", "rust", (11, 500, 128)).is_none());
        assert!(cache.get_fresh("src/hello.rs", "rust", (10, 501, 128)).is_none());
        assert!(cache.get_fresh("src/hello.rs", "rust", (10, 500, 129)).is_none());
        assert!(cache.get_fresh("src/missing.rs", "rust", (10, 500, 128)).is_none());

        // mtime changed, bytes unchanged -> secondary hash lookup still hits.
        assert!(cache.get_by_hash("src/hello.rs", "rust", hash).is_some());
        assert!(cache.get_by_hash("src/hello.rs", "python", hash).is_none());
        assert!(cache.get_by_hash("src/hello.rs", "rust", hash.wrapping_add(1)).is_none());
        assert!(cache.get_by_hash("src/missing.rs", "rust", hash).is_none());
    }

    #[test]
    fn prune_missing_removes_deleted_files() {
        let mut cache = ScanCache::empty(config_fingerprint("cfg"));
        cache.insert("keep.rs".to_string(), sample_entry("rust", (1, 0, 10), 1));
        cache.insert("gone.rs".to_string(), sample_entry("rust", (2, 0, 20), 2));

        let live = HashSet::from(["keep.rs".to_string(), "new.rs".to_string()]);
        cache.prune_missing(&live);

        assert!(cache.files.contains_key("keep.rs"));
        assert!(!cache.files.contains_key("gone.rs"));
        assert_eq!(cache.files.len(), 1);
    }

    #[test]
    fn file_meta_and_fnv1a_basics() {
        let root = unique_temp_dir("meta");
        let file = root.join("sample.rs");
        fs::write(&file, b"abc").expect("write sample");

        let meta = ScanCache::file_meta(&file).expect("file meta");
        assert_eq!(meta.2, 3);
        assert!(ScanCache::file_meta(&root.join("nope.rs")).is_none());

        assert_eq!(fnv1a_64(b""), FNV1A_OFFSET_BASIS);
        assert_eq!(fnv1a_64(b"keenrule"), fnv1a_64(b"keenrule"));
        assert_ne!(fnv1a_64(b"keenrule"), fnv1a_64(b"Keenrule"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn conversions_between_parse_and_cached_types() {
        let tc = TestCase {
            name: "handles_edge_case".to_string(),
            line: 42,
            skipped: true,
            has_assertion: false,
            tautological_only: true,
            body: String::new(),
        };
        let cached_tc = CachedTestCase::from(&tc);
        let round_tc = TestCase::from(&cached_tc);
        assert_eq!(round_tc.name, tc.name);
        assert_eq!(round_tc.line, tc.line);
        assert_eq!(round_tc.skipped, tc.skipped);
        assert_eq!(round_tc.has_assertion, tc.has_assertion);
        assert_eq!(round_tc.tautological_only, tc.tautological_only);

        let decl = DeclaredSymbol {
            name: "run".to_string(),
            line: 7,
            is_entrypoint: true,
            is_test: false,
            is_ignored: true,
        };
        let cached_decl = CachedDecl::from(&decl);
        let round_decl = DeclaredSymbol::from(&cached_decl);
        assert_eq!(round_decl.name, decl.name);
        assert_eq!(round_decl.line, decl.line);
        assert_eq!(round_decl.is_entrypoint, decl.is_entrypoint);
        assert_eq!(round_decl.is_test, decl.is_test);
        assert_eq!(round_decl.is_ignored, decl.is_ignored);
    }
}
