use std::mem;

use openfirewall_config::model::Oversize;
use openfirewall_core::Reason;
use openfirewall_http::MultipartScanner;
use openfirewall_openapi::{BodyKind, BodyPlan, MediaEntry, MultipartCheck, multipart_reason};

/// Most parts in one multipart body.
const MAX_MULTIPART_PARTS: usize = 100;

/// What a request body must respect, decided from its head.
#[derive(Debug, Clone)]
pub struct BodyRules<'s> {
    /// Largest body in bytes.
    pub limit: u64,
    /// The declared media type it matched, for operations.
    pub plan: Option<BodyPlan<'s>>,
    /// Whether JSON, form and multipart bodies are validated against their schemas.
    pub validate_schema: bool,
    /// Largest JSON or form body validated.
    pub json_max: u64,
    /// What to do with a JSON or form body over `json_max`.
    pub oversize: Oversize,
    /// Whether the whole body is read and checked before forwarding (`buffer: full`).
    pub buffer_full: bool,
    /// Form and multipart fields refused unless declared (framework presets).
    pub forbidden: &'static [&'static str],
}

impl BodyRules<'_> {
    /// Only a size limit.
    #[must_use]
    pub fn size_only(limit: u64) -> Self {
        Self {
            limit,
            plan: None,
            validate_schema: false,
            json_max: 0,
            oversize: Oversize::Reject,
            buffer_full: false,
            forbidden: &[],
        }
    }

    /// Whether the body must be read whole before any of it is forwarded.
    #[must_use]
    pub fn buffers(&self) -> bool {
        let parsed_whole = self.validate_schema
            && self
                .plan
                .as_ref()
                .is_some_and(|plan| matches!(plan.kind, BodyKind::Json | BodyKind::Form));
        self.buffer_full || parsed_whole
    }

    /// A fresh inspector for one body.
    #[must_use]
    pub fn inspector(&self) -> BodyInspector<'_> {
        let state = match (&self.plan, self.validate_schema) {
            (Some(plan), true) => match &plan.kind {
                BodyKind::Json | BodyKind::Form => State::Buffer {
                    entry: plan.entry,
                    form: plan.kind == BodyKind::Form,
                    data: Vec::new(),
                },
                BodyKind::Multipart { boundary } => {
                    match MultipartScanner::new(boundary, MAX_MULTIPART_PARTS) {
                        Some(scanner) => State::Multipart {
                            scanner: Box::new(scanner),
                            check: MultipartCheck::new(plan.entry, self.forbidden),
                        },
                        None => State::Failed(Reason::ContentTypeNotAllowed),
                    }
                }
                BodyKind::Opaque => State::Count,
            },
            _ => State::Count,
        };
        BodyInspector {
            rules: self,
            seen: 0,
            state,
        }
    }
}

/// Checks one request body as it is read.
pub struct BodyInspector<'r> {
    rules: &'r BodyRules<'r>,
    seen: u64,
    state: State<'r>,
}

enum State<'r> {
    Count,
    Buffer {
        entry: &'r MediaEntry,
        form: bool,
        data: Vec<u8>,
    },
    Multipart {
        scanner: Box<MultipartScanner>,
        check: MultipartCheck<'r>,
    },
    Failed(Reason),
}

impl BodyInspector<'_> {
    /// Takes the next chunk.
    ///
    /// # Errors
    /// The reason to deny the request; every later call fails the same way.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), Reason> {
        let result = self.step(chunk);
        if let Err(reason) = result {
            self.state = State::Failed(reason);
        }
        result
    }

    fn step(&mut self, chunk: &[u8]) -> Result<(), Reason> {
        self.seen = self.seen.saturating_add(chunk.len() as u64);
        if self.seen > self.rules.limit {
            return Err(Reason::BodyTooLarge);
        }
        match &mut self.state {
            State::Failed(reason) => return Err(*reason),
            State::Count => {}
            State::Buffer { data, .. } => {
                if (data.len() + chunk.len()) as u64 > self.rules.json_max {
                    if self.rules.oversize == Oversize::Reject {
                        return Err(Reason::BodyTooLarge);
                    }
                    self.state = State::Count;
                } else {
                    data.extend_from_slice(chunk);
                }
            }
            State::Multipart { scanner, check } => check.feed(scanner, chunk)?,
        }
        Ok(())
    }

    /// Checks the body once it has ended.
    ///
    /// # Errors
    /// The reason to deny the request.
    pub fn finish(&mut self) -> Result<(), Reason> {
        match mem::replace(&mut self.state, State::Count) {
            State::Failed(reason) => Err(reason),
            State::Count => Ok(()),
            State::Buffer {
                entry,
                form: false,
                data,
            } => entry.check_json(&data),
            State::Buffer {
                entry,
                form: true,
                data,
            } => entry.check_form(&data, self.rules.forbidden),
            State::Multipart { scanner, check } => {
                scanner.finish().map_err(multipart_reason)?;
                check.finish()
            }
        }
    }

    /// Bytes seen so far.
    #[must_use]
    pub fn seen(&self) -> u64 {
        self.seen
    }
}
