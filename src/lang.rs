use crate::config::{Config, CustomLanguageConfig};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentStyle {
    CStyle, // // and /* */ (backticks are JS/TS template literals with ${...})
    Go,     // // and /* */ (backticks are raw literal strings with no interpolation)
    Hash,   // # and Python triple-quoted strings
    Php,    // //, /* */, # (not #[Attribute]), and multiline '...' / "..." strings
    Hcl,    // //, /* */, and # (Terraform/HCL; single-line quotes only)
    Sql,    // -- and /* */
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockStyle {
    Braces,
    Indent,
}

#[derive(Debug)]
pub struct LanguageSpec {
    pub id: String,
    pub display_name: String,
    pub frameworks: Vec<String>,
    pub extensions: Vec<String>,
    pub comment_style: CommentStyle,
    pub block_style: BlockStyle,
    pub inline_tests: bool,
    pub test_file_matchers: Vec<Regex>,
    pub test_fn_matchers: Vec<Regex>,
    pub test_annotation_markers: Vec<String>,
    pub skip_markers: Vec<String>,
    pub assertion_matchers: Vec<Regex>,
    pub tautology_matchers: Vec<Regex>,
    pub fn_decl_matchers: Vec<Regex>,
    pub entrypoint_annotations: Vec<String>,
    pub entrypoint_names: HashSet<String>,
    pub keywords: HashSet<String>,
    pub suggested_test_hint: String,
}

impl LanguageSpec {
    pub fn is_test_file(&self, rel_path: &str) -> bool {
        let norm = rel_path.replace('\\', "/");
        self.test_file_matchers.iter().any(|re| re.is_match(&norm))
    }

    pub fn is_entrypoint_annotation(&self, line: &str) -> bool {
        self.entrypoint_annotations
            .iter()
            .any(|ann| annotation_token_match(line, ann))
    }

    pub fn is_test_annotation(&self, line: &str) -> bool {
        self.test_annotation_markers
            .iter()
            .any(|ann| annotation_token_match(line, ann))
    }

    pub fn is_skip_marker(&self, text: &str) -> bool {
        self.skip_markers.iter().any(|m| text.contains(m.as_str()))
    }
}

pub struct LanguageRegistry {
    specs: Vec<LanguageSpec>,
    ext_map: HashMap<String, usize>,
}

impl LanguageRegistry {
    pub fn build(cfg: &Config) -> Result<Self, String> {
        let mut specs = builtin_languages()?;

        // Apply framework extensions from .keenrule.toml
        for (lang_id, ov) in &cfg.frameworks {
            if let Some(spec) = specs.iter_mut().find(|s| s.id == *lang_id) {
                spec.entrypoint_annotations
                    .extend(ov.entrypoint_annotations.iter().cloned());
                spec.entrypoint_names
                    .extend(ov.entrypoint_names.iter().cloned());
                for pat in &ov.assertion_patterns {
                    spec.assertion_matchers.push(compile_re(pat)?);
                }
                for pat in &ov.test_file_patterns {
                    spec.test_file_matchers.push(compile_re(pat)?);
                }
            }
        }

        // Load user-defined declarative language plugins from .keenrule.toml
        for custom in &cfg.custom_languages {
            specs.push(from_custom(custom)?);
        }

        let mut ext_map = HashMap::new();
        for (idx, spec) in specs.iter().enumerate() {
            for ext in &spec.extensions {
                ext_map.insert(ext.to_ascii_lowercase(), idx);
            }
        }

        Ok(Self { specs, ext_map })
    }

    pub fn for_path(&self, path: &Path) -> Option<&LanguageSpec> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        // Exclude Gradle build scripts (`*.gradle.kts`) from Kotlin source checks; KEEN024 matches `build.gradle.kts` directly.
        if ext == "kts"
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.to_ascii_lowercase().ends_with(".gradle.kts"))
        {
            return None;
        }
        self.ext_map.get(&ext).map(|&i| &self.specs[i])
    }

    pub fn all(&self) -> &[LanguageSpec] {
        &self.specs
    }
}

fn compile_re(pat: &str) -> Result<Regex, String> {
    Regex::new(pat).map_err(|e| format!("invalid regex '{pat}': {e}"))
}

/// Match annotation tokens without treating prefixes as hits (`@Test` vs `@TestParameter`).
/// Annotations that already end in a non-identifier character (`@router.`, `#[test]`) keep
/// substring matching so framework prefixes still match `@router.get`.
fn annotation_token_match(line: &str, ann: &str) -> bool {
    if ann.is_empty() {
        return false;
    }
    let needs_boundary = ann
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    if !needs_boundary {
        return line.contains(ann);
    }
    let mut start = 0;
    while let Some(rel) = line[start..].find(ann) {
        let abs = start + rel;
        let before_ok = abs == 0
            || line[..abs]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        let after = abs + ann.len();
        let next_ok = line[after..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        if before_ok && next_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn compile_all(pats: &[&str]) -> Result<Vec<Regex>, String> {
    pats.iter().map(|p| compile_re(p)).collect()
}

fn str_set(items: &[&str]) -> HashSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn str_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn from_custom(c: &CustomLanguageConfig) -> Result<LanguageSpec, String> {
    let comment_style = match c.comment_style.as_str() {
        "go" => CommentStyle::Go,
        "hash" => CommentStyle::Hash,
        "php" => CommentStyle::Php,
        "sql" => CommentStyle::Sql,
        _ => CommentStyle::CStyle,
    };
    let block_style = match c.block_style.as_str() {
        "indent" => BlockStyle::Indent,
        _ => BlockStyle::Braces,
    };
    Ok(LanguageSpec {
        id: c.id.clone(),
        display_name: c.display_name.clone(),
        frameworks: c.frameworks.clone(),
        extensions: c.extensions.clone(),
        comment_style,
        block_style,
        inline_tests: c.inline_tests,
        test_file_matchers: c
            .test_file_patterns
            .iter()
            .map(|p| compile_re(p))
            .collect::<Result<_, _>>()?,
        test_fn_matchers: c
            .test_fn_patterns
            .iter()
            .map(|p| compile_re(p))
            .collect::<Result<_, _>>()?,
        test_annotation_markers: c.test_annotation_markers.clone(),
        skip_markers: c.skip_markers.clone(),
        assertion_matchers: c
            .assertion_patterns
            .iter()
            .map(|p| compile_re(p))
            .collect::<Result<_, _>>()?,
        tautology_matchers: common_tautologies()?,
        fn_decl_matchers: c
            .fn_decl_patterns
            .iter()
            .map(|p| compile_re(p))
            .collect::<Result<_, _>>()?,
        entrypoint_annotations: c.entrypoint_annotations.clone(),
        entrypoint_names: c.entrypoint_names.iter().cloned().collect(),
        keywords: common_control_keywords(),
        suggested_test_hint: c.suggested_test_hint.clone(),
    })
}

fn common_control_keywords() -> HashSet<String> {
    str_set(&[
        "if", "else", "for", "while", "switch", "case", "catch", "try", "finally", "return",
        "throw", "new", "delete", "typeof", "sizeof", "match", "when", "synchronized", "using",
        "lock", "foreach", "assert", "yield", "await", "super", "this", "self", "constructor",
    ])
}

fn common_tautologies() -> Result<Vec<Regex>, String> {
    compile_all(&[
        r"\bassert\s+True\b",
        r"\bassert!\s*\(\s*true\s*\)",
        r"\bassert_eq!\s*\(\s*true\s*,\s*true\s*\)",
        r"\bassert_eq!\s*\(\s*false\s*,\s*false\s*\)",
        r"\bassert_eq!\s*\(\s*1\s*,\s*1\s*\)",
        r"\bassert_eq!\s*\(\s*0\s*,\s*0\s*\)",
        r"\bassertTrue\s*\(\s*true\s*\)",
        r"\bassertFalse\s*\(\s*false\s*\)",
        r"\bassertEquals\s*\(\s*1\s*,\s*1\s*\)",
        r"\bexpect\s*\(\s*true\s*\)\s*\.\s*toBe\s*\(\s*true\s*\)",
        r"\bexpect\s*\(\s*1\s*\)\s*\.\s*toBe\s*\(\s*1\s*\)",
        r"\bAssert\.True\s*\(\s*true\s*\)",
    ])
}

fn builtin_languages() -> Result<Vec<LanguageSpec>, String> {
    let common_kw = common_control_keywords();

    // 1. TypeScript (GitHub Octoverse #1)
    let ts = LanguageSpec {
        id: "typescript".into(),
        display_name: "TypeScript".into(),
        frameworks: str_vec(&["React", "Next.js", "NestJS", "Express", "Jest", "Vitest", "Playwright"]),
        extensions: str_vec(&["ts", "tsx", "mts", "cts"]),
        comment_style: CommentStyle::CStyle,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)(__tests__|tests?|spec|e2e)/",
            r"\.(test|spec|e2e)\.(ts|tsx|mts|cts)$",
        ])?,
        test_fn_matchers: compile_all(&[
            r#"(?:^|[^.\w])(?:it|test|xit|xtest|fit)\s*(?:\.(?:only|skip|todo|concurrent|serial|failing|each\([^)]*\)))?\s*\(\s*["'`]([^"'`]+)["'`]"#,
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&[".skip(", ".todo(", "xit(", "xtest("]),
        assertion_matchers: compile_all(&[
            r"\bexpect(?:\s*\.\s*\w+)?\s*\(",
            r"\bassert\s*\(",
            r"\bassert\.\w+\s*\(",
            r"\bshould\.\w+",
            r"\.should\s*\(",
            r"\btoHaveBeenCalled",
            r"\btoThrow",
            r"\bassertEquals\s*\(",
            r"\bassertStrictEquals\s*\(",
            r"\bassertRejects\s*\(",
            r"\.expect\s*\(",
            r"\bawait\s+check\s*\(\s*(?:async\s*)?\(",
            r"\bt\.(?:is|true|false|truthy|falsy|like|deepEqual|throws|throwsAsync|notThrows|notThrowsAsync|regex|not|fail|pass|assert)\b",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bexpect\s*\(\s*true\s*\)\s*\.\s*to(?:Be|Equal|StrictEqual)\s*\(\s*true\s*\)",
            r"\bexpect\s*\(\s*false\s*\)\s*\.\s*to(?:Be|Equal|StrictEqual)\s*\(\s*false\s*\)",
            r"\bexpect\s*\(\s*1\s*\)\s*\.\s*to(?:Be|Equal|StrictEqual)\s*\(\s*1\s*\)",
            r"\bassert\s*\(\s*true\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*[<(]",
            r"^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>",
            r"^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_]\w*)\s*=\s*(?:test|it)\.macro(?:<[^>]*>)?\s*\(",
            r"^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:async\s+)?([A-Za-z_]\w*)\s*\([^;]*\)\s*(?::[^{;]+)?\{",
        ])?,
        entrypoint_annotations: str_vec(&[
            "@Controller", "@Injectable", "@Module", "@Get", "@Post", "@Put", "@Delete", "@Patch",
            "@UseGuards", "@UseInterceptors", "@Cron", "@OnEvent", "@SubscribeMessage",
            "@Component", "@Directive", "@Pipe", "@NgModule",
        ]),
        entrypoint_names: str_set(&[
            "main", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
            "middleware", "loader", "action", "generateMetadata", "generateStaticParams",
            "default", "handler", "fetch", "scheduled", "queue", "render",
            "ngOnInit", "ngOnDestroy", "canActivate", "intercept", "transform",
            "onModuleInit", "onApplicationBootstrap", "onModuleDestroy",
            "componentDidMount", "componentWillUnmount", "componentDidUpdate", "componentDidCatch",
            "getDerivedStateFromError", "getDerivedStateFromProps", "shouldComponentUpdate",
            "getServerSideProps", "getStaticProps",
            "generateBundle", "buildStart", "buildEnd", "resolveId", "load", "configureServer",
            "configurePreviewServer", "configResolved", "handleHotUpdate", "transformIndexHtml",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*.test.ts` / `*.spec.ts` file with `expect(...)` assertions.".into(),
    };

    // 2. JavaScript (Stack Overflow #1, GitHub #3)
    let js = LanguageSpec {
        id: "javascript".into(),
        display_name: "JavaScript".into(),
        frameworks: str_vec(&["React", "Next.js", "Express", "Jest", "Vitest", "Mocha", "Node test"]),
        extensions: str_vec(&["js", "jsx", "mjs", "cjs"]),
        comment_style: CommentStyle::CStyle,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)(__tests__|tests?|spec|e2e)/",
            r"\.(test|spec|e2e)\.(js|jsx|mjs|cjs)$",
        ])?,
        test_fn_matchers: compile_all(&[
            r#"(?:^|[^.\w])(?:it|test|xit|xtest|fit)\s*(?:\.(?:only|skip|todo|concurrent|serial|failing|each\([^)]*\)))?\s*\(\s*["'`]([^"'`]+)["'`]"#,
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&[".skip(", ".todo(", "xit(", "xtest("]),
        assertion_matchers: compile_all(&[
            r"\bexpect(?:\s*\.\s*\w+)?\s*\(",
            r"\bassert\s*\(",
            r"\bassert\.\w+\s*\(",
            r"\bshould\.\w+",
            r"\.should\s*\(",
            r"\.expect\s*\(",
            r"\bawait\s+check\s*\(\s*(?:async\s*)?\(",
            r"\bt\.(?:is|true|false|truthy|falsy|like|deepEqual|throws|throwsAsync|notThrows|notThrowsAsync|regex|not|fail|pass|assert)\b",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bexpect\s*\(\s*true\s*\)\s*\.\s*to(?:Be|Equal)\s*\(\s*true\s*\)",
            r"\bassert\s*\(\s*true\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(",
            r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>",
            r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:test|it)\.macro(?:<[^>]*>)?\s*\(",
        ])?,
        entrypoint_annotations: vec![],
        entrypoint_names: ts.entrypoint_names.clone(),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*.test.js` / `*.spec.js` file with `expect(...)` or `assert.*` assertions.".into(),
    };

    // 3. Python (TIOBE #1, GitHub #2)
    let py = LanguageSpec {
        id: "python".into(),
        display_name: "Python".into(),
        frameworks: str_vec(&["pytest", "unittest", "FastAPI", "Flask", "Django", "Celery", "Pydantic"]),
        extensions: str_vec(&["py"]),
        comment_style: CommentStyle::Hash,
        block_style: BlockStyle::Indent,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)tests?/",
            r"(^|/)test_[^/]+\.py$",
            r"_test\.py$",
            r"(^|/)conftest\.py$",
        ])?,
        test_fn_matchers: compile_all(&[
            r"^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\(",
            r"^\s*(?:async\s+)?def\s+(test[A-Z][A-Za-z0-9_]*)\s*\(",
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&[
            "@pytest.mark.skip",
            "@pytest.mark.skipif",
            "@pytest.mark.xfail",
            "@unittest.skip",
            "@unittest.skipIf",
            "@unittest.skipUnless",
            "@unittest.expectedFailure",
            "pytest.skip(",
            "self.skipTest(",
        ]),
        assertion_matchers: compile_all(&[
            r"\bassert\b",
            r"\bself\.assert\w*\s*\(",
            r"\bpytest\.raises\s*\(",
            r"\bpytest\.warns\s*\(",
            r"\bpytest\.fail\s*\(",
            r"\bpytest\.RaisesGroup\s*\(",
            r"\bpytest\.RaisesExc\s*\(",
            r"\bassert_called\w*\s*\(",
            r"\bassert_awaited\w*\s*\(",
            r"\bassert_not_called\s*\(",
            r"\bassert_has_calls\s*\(",
            r"\bself\.fail\s*\(",
            r"\bassert_array_equal\s*\(",
            r"\bassert_allclose\s*\(",
            r"\bassert_frame_equal\s*\(",
            r"\bassert_series_equal\s*\(",
            r"\bcheck\.(equal|is_|almost_equal|raises)\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"^\s*assert\s+True\b",
            r"^\s*assert\s+1\s*==\s*1\b",
            r"\bself\.assertTrue\s*\(\s*True\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(",
        ])?,
        entrypoint_annotations: str_vec(&[
            "@app.", "@router.", "@bp.", "@blueprint.", "@api_view", "@celery.", "@shared_task",
            "@task", "@receiver", "@pytest.fixture", "@fixture", "@click.", "@typer.", "@cli.",
            "@property", "@classmethod", "@staticmethod", "@abstractmethod", "@override",
            "@field_validator", "@model_validator", "@validator", "@root_validator",
            "@admin.register", "@register", "@hookimpl", "@mcp.tool", "@tool",
        ]),
        entrypoint_names: str_set(&[
            "main", "cli", "app", "create_app", "handler", "lambda_handler",
            "setUp", "tearDown", "setUpClass", "tearDownClass", "pytest_configure",
            "get", "post", "put", "patch", "delete", "head", "options",
            "get_queryset", "get_context_data", "get_object", "perform_create",
            "perform_update", "save", "clean", "ready", "handle",
            "add_arguments", "get_success_url", "form_valid", "form_invalid",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `test_<module>.py` file with `pytest` / `assert` checks.".into(),
    };

    // 4. Java (TIOBE #3, GitHub #4 — Spring Boot, Quarkus, Micronaut, JUnit)
    let java = LanguageSpec {
        id: "java".into(),
        display_name: "Java".into(),
        frameworks: str_vec(&["Spring Boot", "Quarkus", "Micronaut", "JUnit 4/5", "Mockito", "AssertJ"]),
        extensions: str_vec(&["java"]),
        comment_style: CommentStyle::CStyle,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)src/test/",
            r"(Test|Tests|IT|Spec)\.java$",
        ])?,
        test_fn_matchers: compile_all(&[
            r"^\s*(?:(?:public|protected|private)\s+)?(?:static\s+)?void\s+(test[A-Za-z0-9_]*)\s*\(",
        ])?,
        test_annotation_markers: str_vec(&[
            "@Test", "@ParameterizedTest", "@RepeatedTest", "@TestFactory", "@TestTemplate",
        ]),
        skip_markers: str_vec(&["@Disabled", "@Ignore", "Assumptions.abort"]),
        assertion_matchers: compile_all(&[
            r"\bassert\w*\s*\(",
            r"\bAssertions\.\w+\s*\(",
            r"\bAssert\.\w+\s*\(",
            r"\bassertThat\w*\s*\(",
            r"\bverify\w*\s*\(",
            r"\bandExpect\s*\(",
            r"\bexpectBody\w*\s*\(",
            r"\bexpectStatus\s*\(",
            r"\bassertThrows\s*\(",
            r"\bassertDoesNotThrow\s*\(",
            r"\bfail\s*\(",
            r"@Test\s*\([^)]*expected\s*=",
            r"\bthen(?:ThrownBy|ExceptionOfType|NoException|Code|Object|IllegalArgumentException|IOException|NullPointerException|RuntimeException|That)\s*\(",
            r"\bthen\s*\(",
            r"\bexpect\.that\s*\(",
            r"\bStepVerifier\b",
            r"\.assertComplete\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bassertTrue\s*\(\s*true\s*\)",
            r"\bassertFalse\s*\(\s*false\s*\)",
            r"\bassertEquals\s*\(\s*1\s*,\s*1\s*\)",
            r"\bassertThat\s*\(\s*true\s*\)\s*\.isTrue\s*\(\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:(?:public|protected|private)\s+)?(?:(?:static|final|synchronized|abstract|default|native)\s+)*(?:<[^>]+>\s+)?[A-Za-z_][\w<>\[\], ?]*\s+([a-z_]\w*)\s*\([^;]*\)\s*(?:throws\s+[^{]+)?\{",
        ])?,
        entrypoint_annotations: str_vec(&[
            // Spring Boot / Spring Framework
            "@SpringBootApplication", "@RestController", "@Controller", "@Service", "@Repository",
            "@Component", "@Configuration", "@Bean", "@Scheduled", "@EventListener",
            "@TransactionalEventListener", "@KafkaListener", "@RabbitListener", "@JmsListener",
            "@SqsListener", "@GetMapping", "@PostMapping", "@PutMapping", "@DeleteMapping",
            "@PatchMapping", "@RequestMapping", "@ExceptionHandler", "@InitBinder",
            "@ModelAttribute", "@ControllerAdvice", "@RestControllerAdvice", "@Aspect",
            "@Before", "@After", "@Around", "@Pointcut", "@PostConstruct", "@PreDestroy",
            "@Async", "@Retryable", "@Recover", "@Cacheable", "@Entity", "@Converter",
            "@JsonCreator", "@JsonValue", "@JsonGetter", "@JsonSetter",
            // JAX-RS / Quarkus / Micronaut / GraphQL / gRPC
            "@Path", "@GET", "@POST", "@PUT", "@DELETE", "@PATCH", "@Produces", "@Consumes",
            "@Singleton", "@ApplicationScoped", "@RequestScoped", "@QueryMapping",
            "@MutationMapping", "@SchemaMapping", "@SubscriptionMapping",
            // Standard Java & test lifecycle
            "@Override", "@BeforeEach", "@AfterEach", "@BeforeAll", "@AfterAll",
            "@BeforeClass", "@AfterClass", "@ParameterizedTest", "@Test", "@MethodSource",
            "@Benchmark", "@Composable", "@PublishedApi",
        ]),
        entrypoint_names: str_set(&[
            "main", "equals", "hashCode", "toString", "compareTo", "run", "call", "close",
            "configure", "doFilter", "doFilterInternal", "supports", "serialize", "deserialize",
            "writeReplace", "readResolve", "readObject", "writeObject", "readObjectNoData",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*Test.java` under `src/test/java` with JUnit/AssertJ assertions.".into(),
    };

    // 5. Kotlin (JVM / Spring Boot / Android / Ktor)
    let kotlin = LanguageSpec {
        id: "kotlin".into(),
        display_name: "Kotlin".into(),
        frameworks: str_vec(&["Spring Boot", "Ktor", "JUnit 5", "Kotest", "MockK", "AssertK"]),
        extensions: str_vec(&["kt", "kts"]),
        comment_style: CommentStyle::CStyle,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)src/(?:test|\w+Test)/",
            r"(Test|Tests|IT|Spec)\.kt$",
        ])?,
        test_fn_matchers: compile_all(&[
            r"^\s*(?:suspend\s+)?fun\s+`?([^`(\n]+)`?\s*\(",
        ])?,
        test_annotation_markers: str_vec(&[
            "@Test", "@ParameterizedTest", "@RepeatedTest", "@TestFactory",
        ]),
        skip_markers: str_vec(&["@Disabled", "@Ignore"]),
        assertion_matchers: compile_all(&[
            r"\bassert\w*(?:<[^()\n]*>)?\s*[({]",
            r"\bassertFailsWith\b",
            r"\bAssertions\.\w+\s*\(",
            r"\bassertThat\w*\s*\(",
            r"\bshould(?:Not\b|(?:Be|NotBe|Contain|Equal|Throw|Match|Have|StartWith|EndWith)\w*)",
            r"\bverify\w*\s*[({]",
            r"\bcoVerify\w*\s*[({]",
            r"\bandExpect\s*[({]",
            r"\bthen(?:ThrownBy|ExceptionOfType|NoException|Code|Object|IllegalArgumentException|IOException|NullPointerException|RuntimeException|That)\s*\(",
            r"\bthen\s*\(",
            r"\bexpect\.that\s*\(",
            r"\bStepVerifier\b",
            r"\.assertComplete\s*\(",
            r"@Test\s*\([^)]*expected\s*=",
            r"\bcheck\s*\(",
            r"\bfail\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bassertTrue\s*\(\s*true\s*\)",
            r"\bassertEquals\s*\(\s*1\s*,\s*1\s*\)",
            r"\btrue\s+shouldBe\s+true\b",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:(?:public|private|protected|internal|open|override|inline|infix|operator|tailrec|suspend)\s+)*fun\s+(?:<[^>]+>\s+)?(?:[A-Za-z_][\w<>]*\.)?([A-Za-z_]\w*)\s*[<(]",
        ])?,
        entrypoint_annotations: java.entrypoint_annotations.clone(),
        entrypoint_names: str_set(&[
            "main", "module", "invoke", "equals", "hashCode", "toString", "compareTo",
            "onCreate", "onStart", "onResume", "onPause", "onStop", "onDestroy", "onBind",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*Test.kt` under `src/test/kotlin` with JUnit/Kotest assertions.".into(),
    };

    // 6. C# (TIOBE #5, GitHub #5 — ASP.NET Core, xUnit, NUnit, MSTest)
    let csharp = LanguageSpec {
        id: "csharp".into(),
        display_name: "C#".into(),
        frameworks: str_vec(&["ASP.NET Core", "xUnit", "NUnit", "MSTest", "FluentAssertions"]),
        extensions: str_vec(&["cs"]),
        comment_style: CommentStyle::CStyle,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)[^/]*Tests?/",
            r"(Test|Tests|Spec)\.cs$",
        ])?,
        test_fn_matchers: vec![],
        test_annotation_markers: str_vec(&["[Fact", "[Theory", "[Test]", "[TestCase", "[TestMethod"]),
        skip_markers: str_vec(&["Skip =", "Skip=", "[Ignore", "Assert.Skip"]),
        assertion_matchers: compile_all(&[
            r"\b(?:Assert|CollectionAssert|StringAssert)\.\w+(?:<[^()]*>)?\s*\(",
            r"\.Should\s*\(\s*\)",
            r"\bVerify\s*\(",
            r"\bVerifyAll\s*\(",
            r"\.(?:Received|DidNotReceive|ReceivedWithAnyArgs|DidNotReceiveWithAnyArgs)\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bAssert\.True\s*\(\s*true\s*\)",
            r"\bAssert\.Equal\s*\(\s*1\s*,\s*1\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:(?:public|private|protected|internal)\s+)?(?:(?:static|virtual|override|async|sealed|abstract|new|partial)\s+)*[A-Za-z_][\w<>\[\], ?]*\s+([A-Za-z_]\w*)\s*(?:<[^>]+>)?\s*\([^;]*\)\s*(?:where\s+[^{]+)?\{",
        ])?,
        entrypoint_annotations: str_vec(&[
            "[ApiController", "[HttpGet", "[HttpPost", "[HttpPut", "[HttpDelete", "[HttpPatch",
            "[Route", "[Authorize", "[AllowAnonymous", "[Function", "[FunctionName",
            "[SetUp]", "[TearDown]", "[OneTimeSetUp]", "[TestInitialize]",
        ]),
        entrypoint_names: str_set(&[
            "Main", "Configure", "ConfigureServices", "Dispose", "DisposeAsync",
            "Equals", "GetHashCode", "ToString", "ExecuteAsync", "StartAsync", "StopAsync",
            "Invoke", "InvokeAsync", "Handle",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*Tests.cs` file with xUnit/NUnit `Assert.*` or `.Should()` assertions.".into(),
    };

    // 7. Go (GitHub Top 10, cloud-native standard)
    let go = LanguageSpec {
        id: "go".into(),
        display_name: "Go".into(),
        frameworks: str_vec(&["testing", "testify", "net/http", "Gin", "Echo", "Fiber"]),
        extensions: str_vec(&["go"]),
        comment_style: CommentStyle::Go,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[r"_test\.go$"])?,
        test_fn_matchers: compile_all(&[
            r"^\s*func\s+((?:Test|Fuzz|Example)[A-Za-z0-9_]*)\s*\(",
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&[".Skip(", ".Skipf(", ".SkipNow("]),
        assertion_matchers: compile_all(&[
            r"\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\(",
            r"\bassert\.\w+\s*\(",
            r"\brequire\.\w+\s*\(",
            r"\bExpect\s*\(",
            r"\bcmp\.Diff\s*\(",
            r"\breflect\.DeepEqual\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bassert\.True\s*\([^,]+,\s*true\s*\)",
            r"\brequire\.True\s*\([^,]+,\s*true\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]+\])?\s*\(",
        ])?,
        entrypoint_annotations: vec![],
        entrypoint_names: str_set(&[
            "main", "init", "ServeHTTP", "Error", "String", "MarshalJSON", "UnmarshalJSON",
            "Read", "Write", "Close", "Len", "Less", "Swap",
            "ReadFrom", "WriteTo", "Flush", "Hijack", "CloseWrite", "IsBoolFlag", "Scan", "Value",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `<file>_test.go` with `t.Errorf`/`t.Fatalf` or `testify` assertions.".into(),
    };

    // 8. Rust (TIOBE #9, Stack Overflow #1 Most Admired, GitHub 160%+ YoY)
    let rust = LanguageSpec {
        id: "rust".into(),
        display_name: "Rust".into(),
        frameworks: str_vec(&["cargo test", "Tokio", "Axum", "Actix-web", "Rocket", "Tauri", "Serde"]),
        extensions: str_vec(&["rs"]),
        comment_style: CommentStyle::CStyle,
        block_style: BlockStyle::Braces,
        inline_tests: true,
        test_file_matchers: compile_all(&[r"(^|/)tests/[^/]+\.rs$", r"_test\.rs$"])?,
        test_fn_matchers: vec![],
        test_annotation_markers: str_vec(&[
            "#[test]", "#[tokio::test", "#[async_std::test", "#[actix_rt::test",
            "#[rstest", "#[test_case",
        ]),
        skip_markers: str_vec(&["#[ignore"]),
        assertion_matchers: compile_all(&[
            r"\bassert!\s*\(",
            r"\bassert_eq!\s*\(",
            r"\bassert_ne!\s*\(",
            r"\bdebug_assert\w*!\s*\(",
            r"\bassert_matches!\s*\(",
            r"\bpanic!\s*\(",
            r"#\[should_panic",
            r"\binsta::assert_\w*!\s*\(",
            r"\bassert_\w*snapshot!\s*\(",
            r"\bassert_\w+(?:::<[^()]*>)?\s*\(",
            r"\bpredicates::",
            r"\.(?:compile_fail|pass)\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bassert!\s*\(\s*true\s*\)",
            r"\bassert_eq!\s*\(\s*1\s*,\s*1\s*\)",
            r"\bassert_eq!\s*\(\s*true\s*,\s*true\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:default|const|async|unsafe)\s+)*(?:extern\s+\S+\s+)?fn\s+([A-Za-z_]\w*)\s*[<(]",
        ])?,
        entrypoint_annotations: str_vec(&[
            "#[tokio::main", "#[actix_web::main", "#[actix_web::get", "#[actix_web::post",
            "#[actix_web::put", "#[actix_web::delete", "#[rocket::get", "#[rocket::post",
            "#[tauri::command", "#[no_mangle]", "#[export_name", "#[wasm_bindgen",
            "#[pyfunction", "#[pymethods", "#[proc_macro", "#[test]", "#[tokio::test",
            "#[bench]", "#[allow(dead_code)]",
        ]),
        entrypoint_names: str_set(&[
            "main", "fmt", "default", "from", "into", "try_from", "try_into",
            "drop", "clone", "eq", "cmp", "partial_cmp", "hash", "deref", "deref_mut",
            "next", "poll", "call", "serialize", "deserialize", "as_ref", "borrow",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add unit tests in a `#[cfg(test)] mod tests` block or `tests/` integration test with `assert!`/`assert_eq!`.".into(),
    };

    // 9. PHP (TIOBE #10, GitHub Top 10 — Laravel, Symfony, PHPUnit, Pest)
    let php = LanguageSpec {
        id: "php".into(),
        display_name: "PHP".into(),
        frameworks: str_vec(&["Laravel", "Symfony", "PHPUnit", "Pest"]),
        extensions: str_vec(&["php"]),
        comment_style: CommentStyle::Php,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(?i)(^|/)tests?/",
            r"(Test|Tests)\.php$",
        ])?,
        test_fn_matchers: compile_all(&[
            r"^\s*(?:(?:public|protected|private)\s+)?(?:static\s+)?function\s+(test[A-Za-z0-9_]*)\s*\(",
            r#"\b(?:it|test)\s*\(\s*["']([^"']+)["']"#,
        ])?,
        test_annotation_markers: str_vec(&["#[Test]", "@test"]),
        skip_markers: str_vec(&["markTestSkipped(", "->skip("]),
        assertion_matchers: compile_all(&[
            r"\$this->assert\w+\s*\(",
            r"->assert[A-Z]\w*\s*\(",
            r"\bself::assert\w+\s*\(",
            r"\bAssert::\w+\s*\(",
            r"\b[A-Z]\w*::assert\w+\s*\(",
            r"\bexpect\s*\(",
            r"\$this->expectException\w*\s*\(",
            r"->expects\s*\(",
            r"\bexpectNotToPerformAssertions\b",
            r"\bDoesNotPerformAssertions\b",
            r"\baddToAssertionCount\s*\(",
            r"\bshouldReceive\s*\(",
            r"->throws\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"\$this->assertTrue\s*\(\s*true\s*\)",
            r"\$this->assertEquals\s*\(\s*1\s*,\s*1\s*\)",
            r"\bexpect\s*\(\s*true\s*\)\s*->toBeTrue\s*\(\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:(?:public|protected|private)\s+)?(?:(?:static|final|abstract)\s+)*function\s+([A-Za-z_]\w*)\s*\(",
        ])?,
        entrypoint_annotations: str_vec(&[
            "#[Route", "#[AsCommand", "#[AsEventListener", "#[AsController", "#[Test]",
            "#[Override", r"#[\Override",
        ]),
        entrypoint_names: str_set(&[
            "handle", "boot", "register", "up", "down", "rules", "authorize", "toArray",
            "via", "broadcastOn", "index", "show", "create", "store", "edit", "update", "destroy",
            "setUp", "tearDown",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*Test.php` under `tests/` with PHPUnit `$this->assert*` or Pest `expect(...)`.".into(),
    };

    // 10. C / C++ (TIOBE #2 & #4, GitHub Top 10 — GoogleTest, Catch2)
    let cpp = LanguageSpec {
        id: "cpp".into(),
        display_name: "C/C++".into(),
        frameworks: str_vec(&["GoogleTest", "Catch2", "doctest", "CMake/CTest"]),
        extensions: str_vec(&["c", "cc", "cpp", "cxx", "h", "hpp", "hh"]),
        comment_style: CommentStyle::CStyle,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)tests?/",
            r"(_test|_unittest|Test)\.(c|cc|cpp|cxx)$",
        ])?,
        test_fn_matchers: compile_all(&[
            r"^\s*TEST(?:_F|_P)?\s*\(\s*[^,]+,\s*([A-Za-z_]\w*)\s*\)",
            r#"^\s*TEST_CASE\s*\(\s*"([^"]+)""#,
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&["DISABLED_", "GTEST_SKIP(", "SKIP("]),
        assertion_matchers: compile_all(&[
            r"\b(?:EXPECT|ASSERT)_[A-Z0-9_]+\s*\(",
            r"\b(?:REQUIRE|CHECK)(?:_[A-Z0-9_]+)?\s*\(",
            r"\bassert\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"\b(?:EXPECT|ASSERT)_TRUE\s*\(\s*true\s*\)",
            r"\bREQUIRE\s*\(\s*true\s*\)",
            r"\bassert\s*\(\s*true\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:(?:static|inline|virtual|extern|constexpr)\s+)*[A-Za-z_][\w:*&<>\s]*?\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?(?:noexcept\s*)?(?:override\s*)?\{",
        ])?,
        entrypoint_annotations: vec![],
        entrypoint_names: str_set(&["main", "SetUp", "TearDown"]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*_test.cpp` file with `EXPECT_*` / `ASSERT_*` or `REQUIRE(...)` checks.".into(),
    };

    // 11. SQL / PostgreSQL (Stack Overflow Top 3, TIOBE Top 10 — pgTAP, dbt, Flyway, Supabase)
    let sql = LanguageSpec {
        id: "sql".into(),
        display_name: "SQL (Postgres)".into(),
        frameworks: str_vec(&["PostgreSQL", "pgTAP", "dbt", "Flyway", "Liquibase", "Supabase"]),
        extensions: str_vec(&["sql"]),
        comment_style: CommentStyle::Sql,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)(tests?|pgtap)/",
            r"(_test|_spec)\.sql$",
            r"\.(test|spec)\.sql$",
            r"(^|/)test_[^/]+\.sql$",
        ])?,
        test_fn_matchers: compile_all(&[
            r"(?i)^\s*CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:[A-Za-z_]\w*\.)?(test_[A-Za-z0-9_]+)\s*\(",
            r"(?i)^\s*SELECT\s+(?:plan|no_plan)\s*\(([^)]*)\)",
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&["skip(", "SKIP("]),
        assertion_matchers: compile_all(&[
            r"(?i)\b(?:is|isnt|ok|matches|imatches|cmp_ok|pass|fail|throws_ok|lives_ok|results_eq|results_ne|set_eq|bag_eq|is_empty|has_table|has_column|has_function|has_index|has_trigger|col_type_is|col_not_null)\s*\(",
            r"(?i)\bRAISE\s+EXCEPTION\b",
            r"(?i)\bASSERT\b",
        ])?,
        tautology_matchers: compile_all(&[
            r"(?i)\bok\s*\(\s*true\s*\)",
            r"(?i)\bis\s*\(\s*1\s*,\s*1\b",
            r"(?i)\bASSERT\s+true\b",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"(?i)^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(",
        ])?,
        entrypoint_annotations: vec![],
        entrypoint_names: str_set(&["up", "down", "seed"]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching pgTAP/SQL test file (`*.test.sql` or under `tests/`) with `is(...)`/`ok(...)`/`results_eq(...)` assertions.".into(),
    };

    // 12. Terraform / HCL (GitHub Octoverse Top 10 — Terraform, OpenTofu, terraform test)
    let terraform = LanguageSpec {
        id: "terraform".into(),
        display_name: "Terraform (HCL)".into(),
        frameworks: str_vec(&["Terraform", "OpenTofu", "terraform test", "Terratest"]),
        extensions: str_vec(&["tf", "hcl"]),
        comment_style: CommentStyle::Hcl,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"\.tftest\.hcl$",
            r"(^|/)tests?/.*\.(tf|hcl)$",
        ])?,
        test_fn_matchers: compile_all(&[
            r#"^\s*run\s+"([^"]+)"\s*\{"#,
        ])?,
        test_annotation_markers: vec![],
        skip_markers: vec![],
        assertion_matchers: compile_all(&[
            r"\bassert\s*\{",
            r"\bcondition\s*=",
            r"\bexpect_failures\s*=",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bcondition\s*=\s*true\b",
        ])?,
        fn_decl_matchers: compile_all(&[
            r#"^\s*variable\s+"([A-Za-z_][\w-]*)"\s*\{"#,
        ])?,
        entrypoint_annotations: vec![],
        entrypoint_names: str_set(&["region", "env", "environment", "project", "tags"]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*.tftest.hcl` test file with `run \"...\" { assert { condition = ... } }` checks.".into(),
    };

    // 13. Swift (SwiftUI, AppKit, UIKit, XCTest, Swift Testing, Vapor)
    let swift = LanguageSpec {
        id: "swift".into(),
        display_name: "Swift".into(),
        frameworks: str_vec(&["SwiftUI", "AppKit", "UIKit", "XCTest", "Swift Testing", "Vapor"]),
        extensions: str_vec(&["swift"]),
        comment_style: CommentStyle::CStyle,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)Tests/",
            r"(Test|Tests|Spec)\.swift$",
        ])?,
        test_fn_matchers: compile_all(&[
            r"^\s*(?:(?:public|internal|private|fileprivate|open|override|final|static|class|nonisolated|@MainActor)\s+)*func\s+(test[A-Za-z0-9_]*)\s*\(",
        ])?,
        test_annotation_markers: str_vec(&["@Test"]),
        skip_markers: str_vec(&["XCTSkip(", ".disabled("]),
        assertion_matchers: compile_all(&[
            r"\bXCTAssert\w*\s*\(",
            r"\bXCTFail\s*\(",
            r"\bXCTUnwrap\s*\(",
            r"#expect\s*\(",
            r"#require\s*\(",
            r"\bIssue\.record\s*\(",
            r"\bassert\s*\(",
            r"\bprecondition\s*\(",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bXCTAssertTrue\s*\(\s*true\s*\)",
            r"\bXCTAssertFalse\s*\(\s*false\s*\)",
            r"\bXCTAssertEqual\s*\(\s*1\s*,\s*1\b",
            r"#expect\s*\(\s*true\s*\)",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:(?:public|internal|private|fileprivate|open|override|final|static|class|mutating|nonmutating|nonisolated|@objc|@MainActor|@discardableResult)\s+)*func\s+([A-Za-z_]\w*)\s*[<(]",
        ])?,
        entrypoint_annotations: str_vec(&[
            "@main", "@objc", "@IBAction", "@IBOutlet", "@Test", "@Suite", "@Preview",
        ]),
        entrypoint_names: str_set(&[
            "main", "body", "applicationDidFinishLaunching", "applicationWillTerminate",
            "applicationShouldTerminate", "applicationShouldTerminateAfterLastWindowClosed",
            "applicationShouldHandleReopen", "applicationDidBecomeActive", "applicationDidResignActive",
            "applicationWillResignActive", "applicationDidEnterBackground", "applicationWillEnterForeground",
            "popoverWillShow", "popoverDidShow", "popoverWillClose", "popoverDidClose",
            "windowWillClose", "windowDidResize", "makeNSView", "updateNSView",
            "makeUIView", "updateUIView", "makeNSViewController", "updateNSViewController",
            "makeCoordinator", "makeBody", "viewDidLoad", "viewWillAppear", "viewDidAppear",
            "viewWillDisappear", "viewDidLayout", "draw", "layout", "mouseDown", "mouseUp",
            "mouseDragged", "mouseMoved", "scrollWheel", "keyDown", "keyUp", "acceptsFirstMouse",
            "setUp", "tearDown", "setUpWithError", "tearDownWithError",
            "encode", "hash", "path", "sizeThatFits", "placeSubviews", "reduce",
            "dropEntered", "dropExited", "dropUpdated", "performDrop", "validateDrop",
            "configure", "boot", "prepare", "revert",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*Tests.swift` under `Tests/` with `XCTAssert*` or `#expect(...)` assertions.".into(),
    };

    // 14. Ruby / Ruby on Rails (RSpec, Minitest, Sidekiq, Rake)
    let ruby = LanguageSpec {
        id: "ruby".into(),
        display_name: "Ruby".into(),
        frameworks: str_vec(&["Ruby on Rails", "RSpec", "Minitest", "Sidekiq", "Rake"]),
        extensions: str_vec(&["rb", "rake"]),
        comment_style: CommentStyle::Hash,
        block_style: BlockStyle::Indent,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(^|/)(spec|test)/",
            r"(_spec|_test)\.rb$",
        ])?,
        test_fn_matchers: compile_all(&[
            r"^\s*def\s+(test_[A-Za-z0-9_?!]+)",
            r#"^\s*(?:it|specify|xit|xspecify)\s*\(?\s*["']([^"']+)["']"#,
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&["skip(", "skip ", "pending(", "pending ", "xit ", "xspecify "]),
        assertion_matchers: compile_all(&[
            r"\bexpect\s*\(",
            r"\bassert\w*\b",
            r"\brefute\w*\b",
            r"\.should\b",
            r"\.to\s+",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bexpect\s*\(\s*true\s*\)\s*\.to\s+eq\s*\(\s*true\s*\)",
            r"\bassert\s+true\b",
            r"\bassert_equal\s+1\s*,\s*1\b",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)",
        ])?,
        entrypoint_annotations: vec![],
        entrypoint_names: str_set(&[
            "initialize", "call", "perform", "change", "up", "down",
            "index", "show", "new", "create", "edit", "update", "destroy",
            "setup", "teardown", "to_s", "to_h", "to_json", "as_json", "method_missing",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `*_spec.rb` or `*_test.rb` with RSpec `expect(...)` or Minitest `assert*` checks.".into(),
    };

    // 15. Bash / Shell (BATS, shunit2, opt-in ShellCheck plugin)
    let bash = LanguageSpec {
        id: "bash".into(),
        display_name: "Bash / Shell".into(),
        frameworks: str_vec(&["Bash", "BATS (bats-core)", "shunit2", "ShellCheck (plugin)"]),
        extensions: str_vec(&["sh", "bash", "zsh", "bats"]),
        comment_style: CommentStyle::Hash,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"\.bats$",
            r"(^|/)tests?/.*\.(sh|bash)$",
            r"_test\.(sh|bash)$",
        ])?,
        test_fn_matchers: compile_all(&[
            r#"^\s*@test\s+["']([^"']+)["']"#,
            r"^\s*(?:function\s+)?(test_[A-Za-z0-9_]+)\s*\(\s*\)",
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&["\n  skip", "\n\tskip", "skip \""]),
        assertion_matchers: compile_all(&[
            r"\bassert\w*\b",
            r"\brefute\w*\b",
            r#"\[\s*["']?\$?(?:status|output|lines)\b"#,
            r#"\[\[\s*["']?\$?(?:status|output|lines)\b"#,
            r"\[\s+[^\]]*\s(?:-[a-z]{1,2}|==|!=|=)\s",
            r"\[\[\s+[^\]]*\s(?:-[a-z]{1,2}|==|!=|=~|=)\s",
            r"\[\s+-[a-z]\s+",
            r"\btest\s+-[a-z]\b",
            r"\bfail\b",
            r"\bexit\s+1\b",
        ])?,
        tautology_matchers: compile_all(&[
            r"\bassert\s+true\b",
            r"\bassert_equal\s+1\s+1\b",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\s*\)\s*\{",
            r"^\s*function\s+([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*\{",
            r"^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\s*\)\s*$",
        ])?,
        entrypoint_annotations: vec![],
        entrypoint_names: str_set(&[
            "main", "usage", "help", "setup", "teardown", "setup_file", "teardown_file",
        ]),
        keywords: common_kw.clone(),
        suggested_test_hint: "Add or update a matching `tests/*.bats` file with BATS `@test` and `assert*` / `[ \"$status\" -eq 0 ]` checks.".into(),
    };

    // 16. PowerShell (Pester, PSScriptAnalyzer)
    let powershell = LanguageSpec {
        id: "powershell".into(),
        display_name: "PowerShell".into(),
        frameworks: str_vec(&["PowerShell", "Pester", "PSScriptAnalyzer"]),
        extensions: str_vec(&["ps1", "psm1", "psd1"]),
        comment_style: CommentStyle::Hash,
        block_style: BlockStyle::Braces,
        inline_tests: false,
        test_file_matchers: compile_all(&[
            r"(?i)\.tests\.ps1$",
            r"(?i)(^|/)tests?/.*\.ps1$",
        ])?,
        test_fn_matchers: compile_all(&[
            r#"(?i)^\s*It\s+["']([^"']+)["']"#,
        ])?,
        test_annotation_markers: vec![],
        skip_markers: str_vec(&["-Skip", "-Pending"]),
        assertion_matchers: compile_all(&[
            r"(?i)\bShould\s+-",
            r"(?i)\bAssert-\w+",
            r"(?i)\bthrow\b",
        ])?,
        tautology_matchers: compile_all(&[
            r"(?i)\$true\s*\|\s*Should\s+-Be\s+\$true\b",
            r"(?i)\b1\s*\|\s*Should\s+-Be\s+1\b",
        ])?,
        fn_decl_matchers: compile_all(&[
            r"(?i)^\s*(?:function|filter)\s+(?:(?:global|script|local|private):)?([A-Za-z_][A-Za-z0-9_-]*)",
        ])?,
        entrypoint_annotations: vec![],
        entrypoint_names: str_set(&["main", "BeforeAll", "AfterAll", "BeforeEach", "AfterEach"]),
        keywords: common_kw,
        suggested_test_hint: "Add or update a matching `*.Tests.ps1` Pester test file with `It` blocks and `Should -Be` assertions.".into(),
    };

    Ok(vec![
        ts, js, py, java, kotlin, csharp, go, rust, php, cpp, sql, terraform, swift, ruby, bash,
        powershell,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_annotation_does_not_match_longer_tokens() {
        assert!(annotation_token_match("@Test", "@Test"));
        assert!(annotation_token_match("@Test()", "@Test"));
        assert!(!annotation_token_match("@TestParameter", "@Test"));
        assert!(annotation_token_match("@router.get(", "@router."));
        assert!(annotation_token_match("#[test]", "#[test]"));
        assert!(annotation_token_match("#[Override]", "#[Override"));
        assert!(annotation_token_match(r"#[\Override]", r"#[\Override"));
        assert!(!annotation_token_match("#[OverrideCustom]", "#[Override"));
    }

    #[test]
    fn gradle_kts_excluded_and_multilang_test_paths_and_entrypoints() {
        let reg = LanguageRegistry::build(&Config::default()).unwrap();
        for excluded in ["build.gradle.kts", "app/build.gradle.kts", "settings.gradle.kts"] {
            assert!(reg.for_path(Path::new(excluded)).is_none(), "{excluded} should be excluded");
        }
        assert_eq!(reg.for_path(Path::new("script.kts")).unwrap().id, "kotlin");

        let php = reg.for_path(Path::new("src/Foo.php")).unwrap();
        assert!(php.is_test_file("src/Tests/ValueResolverTest.php"));
        assert!(php.is_test_file("Tests/Helper.php"));
        assert!(!php.is_test_file("src/App/Resolver.php"));
        assert!(php.is_entrypoint_annotation("#[Override]"));
        assert!(php.is_entrypoint_annotation(r"#[\Override]"));

        let kt = reg.for_path(Path::new("src/Foo.kt")).unwrap();
        assert!(kt.is_test_file("src/commonTest/kotlin/Foo.kt"));
        assert!(kt.is_test_file("src/jvmTest/kotlin/Foo.kt"));
        assert!(!kt.is_test_file("src/commonMain/kotlin/Foo.kt"));
        for ann in ["@Benchmark", "@Composable", "@PublishedApi"] {
            assert!(kt.is_entrypoint_annotation(ann), "kotlin missing {ann}");
            assert!(
                reg.for_path(Path::new("src/Foo.java"))
                    .unwrap()
                    .is_entrypoint_annotation(ann),
                "java missing {ann}"
            );
        }

        let go = reg.for_path(Path::new("pkg/io.go")).unwrap();
        for m in [
            "ReadFrom",
            "WriteTo",
            "Flush",
            "Hijack",
            "CloseWrite",
            "IsBoolFlag",
            "Scan",
            "Value",
        ] {
            assert!(go.entrypoint_names.contains(m), "go missing {m}");
        }
    }
}
