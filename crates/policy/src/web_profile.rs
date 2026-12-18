use http::Method;
use openfirewall_config::model::WebRoute;
use openfirewall_config::values::ByteSize;
use openfirewall_core::Reason;
use openfirewall_http::NormalizedPath;
use openfirewall_openapi::PathTemplate;
use regex::{Regex, RegexBuilder};

/// Largest compiled regex for one route parameter.
const PARAM_REGEX_BYTES: usize = 64 * 1024;

/// The pages and forms of a `web` site, in declaration order.
#[derive(Debug)]
pub(crate) struct WebProfile {
    routes: Vec<CompiledWebRoute>,
}

/// One `web` route, compiled.
#[derive(Debug)]
pub struct CompiledWebRoute {
    text: String,
    path: WebPath,
    methods: Vec<Method>,
    params: Vec<(String, Regex)>,
    body: Option<WebBodyRule>,
}

#[derive(Debug)]
enum WebPath {
    Template(PathTemplate),
    Prefix(String),
}

/// The body a route accepts.
#[derive(Debug)]
pub(crate) struct WebBodyRule {
    pub(crate) content_types: Vec<String>,
    pub(crate) max: Option<ByteSize>,
}

impl WebProfile {
    /// Compiles routes; errors name the route.
    pub(crate) fn new(routes: &[WebRoute]) -> Result<Self, String> {
        routes
            .iter()
            .enumerate()
            .map(|(index, route)| CompiledWebRoute::new(route).map_err(|e| format!("routes[{index}]: {e}")))
            .collect::<Result<_, _>>()
            .map(|routes| Self { routes })
    }

    /// The first route that declares the request. A route whose path matches with another
    /// method gives `method_not_allowed`; a template whose parameter fails its regex gives
    /// `param_invalid`, unless a later route declares the request.
    pub(crate) fn find(
        &self,
        method: &Method,
        path: &NormalizedPath<'_>,
    ) -> Result<&CompiledWebRoute, Reason> {
        let segments: Vec<&str> = path.segments().collect();
        let mut refusal = Reason::PathNotDeclared;
        for route in &self.routes {
            match route.matches(path.decoded(), &segments) {
                PathMatch::No => {}
                PathMatch::BadParam => {
                    if refusal == Reason::PathNotDeclared {
                        refusal = Reason::ParamInvalid;
                    }
                }
                PathMatch::Yes if route.allows(method) => return Ok(route),
                PathMatch::Yes => refusal = Reason::MethodNotAllowed,
            }
        }
        Err(refusal)
    }

    /// One line per route, for `openfirewall routes`.
    pub(crate) fn describe(&self) -> Vec<String> {
        self.routes
            .iter()
            .map(|route| {
                let methods: Vec<&str> = route.methods.iter().map(Method::as_str).collect();
                let body = route
                    .body
                    .as_ref()
                    .map_or_default(|body| format!("  body: {}", body.content_types.join(", ")));
                format!(
                    "allow {:<12} {}{body}  (web route)",
                    methods.join(","),
                    route.text
                )
            })
            .collect()
    }
}

impl PartialEq for CompiledWebRoute {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for CompiledWebRoute {}

enum PathMatch {
    No,
    BadParam,
    Yes,
}

impl CompiledWebRoute {
    fn new(route: &WebRoute) -> Result<Self, String> {
        let path = match (&route.path, &route.path_prefix) {
            (Some(template), _) => WebPath::Template(PathTemplate::parse(template)?),
            (None, Some(prefix)) => WebPath::Prefix(prefix.as_str().to_owned()),
            (None, None) => return Err("a route needs `path` or `path_prefix`".to_owned()),
        };
        let text = match &path {
            WebPath::Template(template) => template.as_str().to_owned(),
            WebPath::Prefix(prefix) => format!("{prefix}**"),
        };
        let mut methods: Vec<Method> = route
            .methods
            .iter()
            .filter_map(|m| Method::from_bytes(m.as_str().as_bytes()).ok())
            .collect();
        if methods.is_empty() {
            methods.push(Method::GET);
        }
        if methods.contains(&Method::GET) && !methods.contains(&Method::HEAD) {
            methods.push(Method::HEAD);
        }
        let params = route
            .params
            .iter()
            .map(|(name, pattern)| {
                RegexBuilder::new(&format!("^(?:{pattern})$"))
                    .size_limit(PARAM_REGEX_BYTES)
                    .build()
                    .map(|regex| (name.clone(), regex))
                    .map_err(|e| format!("param {name:?}: {e}"))
            })
            .collect::<Result<_, _>>()?;
        let body = route.body.as_ref().map(|body| WebBodyRule {
            content_types: body
                .content_types
                .iter()
                .map(|t| t.to_ascii_lowercase())
                .collect(),
            max: body.max,
        });
        Ok(Self {
            text,
            path,
            methods,
            params,
            body,
        })
    }

    fn matches(&self, decoded: &str, segments: &[&str]) -> PathMatch {
        match &self.path {
            WebPath::Prefix(prefix) if decoded.starts_with(prefix.as_str()) => PathMatch::Yes,
            WebPath::Prefix(_) => PathMatch::No,
            WebPath::Template(template) if !template.matches(segments) => PathMatch::No,
            WebPath::Template(template) => {
                let captures = template.captures(segments);
                let valid = self.params.iter().all(|(name, regex)| {
                    captures
                        .iter()
                        .find(|(captured, _)| captured == name)
                        .is_some_and(|(_, value)| regex.is_match(value))
                });
                if valid {
                    PathMatch::Yes
                } else {
                    PathMatch::BadParam
                }
            }
        }
    }

    fn allows(&self, method: &Method) -> bool {
        self.methods.contains(method)
    }

    /// The template or prefix, for logs.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.text
    }

    /// A template without parameters: the path is declared exactly, so presets leave it.
    pub(crate) fn is_literal(&self) -> bool {
        matches!(&self.path, WebPath::Template(template) if !template.as_str().contains('{'))
    }

    pub(crate) fn body(&self) -> Option<&WebBodyRule> {
        self.body.as_ref()
    }
}
