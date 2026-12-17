/// A value a template can insert. There is nothing else in the template language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Variable {
    Status,
    StatusText,
    RequestId,
    Host,
    Timestamp,
    Reason,
    ReasonClass,
}

impl Variable {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "status" => Self::Status,
            "status_text" => Self::StatusText,
            "request_id" => Self::RequestId,
            "host" => Self::Host,
            "timestamp" => Self::Timestamp,
            "reason" => Self::Reason,
            "reason_class" => Self::ReasonClass,
            _ => return None,
        })
    }
}
