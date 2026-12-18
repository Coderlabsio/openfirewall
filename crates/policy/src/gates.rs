use std::net::IpAddr;

use http::{HeaderMap, HeaderName, Method};
use ipnet::IpNet;
use openfirewall_config::model::PreRule;

/// A site's `pre_rules`, compiled. Checked before anything else, in every mode.
#[derive(Debug, Default)]
pub(crate) struct Gates {
    gates: Vec<Gate>,
    /// `require_header` headers with `strip_after_check`, removed before forwarding.
    strip: Vec<HeaderName>,
}

#[derive(Debug)]
struct Gate {
    name: String,
    exact: Option<String>,
    prefix: Option<String>,
    methods: Vec<Method>,
    ip_in: Vec<IpNet>,
    ip_not_in: Vec<IpNet>,
    check: Check,
}

#[derive(Debug)]
enum Check {
    Deny,
    Header(HeaderName, Vec<u8>),
    ClientCert,
}

impl Gates {
    pub(crate) fn new(pre_rules: &[PreRule]) -> Self {
        let mut strip = Vec::new();
        let gates = pre_rules
            .iter()
            .filter_map(|rule| {
                let check = match &rule.require_header {
                    Some(header) => {
                        let name =
                            HeaderName::from_bytes(header.name.to_ascii_lowercase().as_bytes()).ok()?;
                        if rule.strip_after_check {
                            strip.push(name.clone());
                        }
                        Check::Header(name, header.equals.as_bytes().to_vec())
                    }
                    None if rule.require_client_cert => Check::ClientCert,
                    None => Check::Deny,
                };
                let matcher = &rule.matcher;
                Some(Gate {
                    name: rule.name.clone(),
                    exact: matcher.path.as_ref().map(|p| p.as_str().to_owned()),
                    prefix: matcher.path_prefix.as_ref().map(|p| p.as_str().to_owned()),
                    methods: matcher
                        .methods
                        .iter()
                        .filter_map(|m| Method::from_bytes(m.as_str().as_bytes()).ok())
                        .collect(),
                    ip_in: matcher.client_ip_in.clone(),
                    ip_not_in: matcher.client_ip_not_in.clone(),
                    check,
                })
            })
            .collect();
        Self { gates, strip }
    }

    /// The first gate that refuses the request, by name. `path` is the decoded path, or
    /// `None` when it does not normalize: path conditions then count as met, so a gate
    /// never fails open on a path the site would refuse anyway.
    pub(crate) fn check(
        &self,
        method: &Method,
        path: Option<&str>,
        client: IpAddr,
        headers: &HeaderMap,
        client_cert: bool,
    ) -> Result<(), &str> {
        for gate in &self.gates {
            if gate.applies(method, path, client) && !gate.passes(headers, client_cert) {
                return Err(&gate.name);
            }
        }
        Ok(())
    }

    /// Headers to remove before forwarding.
    pub(crate) fn strip(&self) -> &[HeaderName] {
        &self.strip
    }

    /// One line per gate, for `openfirewall routes`.
    pub(crate) fn describe(&self) -> Vec<String> {
        self.gates
            .iter()
            .map(|gate| {
                let mut what = Vec::new();
                if let Some(path) = &gate.exact {
                    what.push(path.clone());
                }
                if let Some(prefix) = &gate.prefix {
                    what.push(format!("{prefix}**"));
                }
                if !gate.ip_in.is_empty() {
                    what.push(format!("client in {}", join(&gate.ip_in)));
                }
                if !gate.ip_not_in.is_empty() {
                    what.push(format!("client not in {}", join(&gate.ip_not_in)));
                }
                match &gate.check {
                    Check::Header(name, _) => what.push(format!("without {name}")),
                    Check::ClientCert => what.push("without a client certificate".to_owned()),
                    Check::Deny => {}
                }
                let methods = if gate.methods.is_empty() {
                    "*".to_owned()
                } else {
                    gate.methods
                        .iter()
                        .map(Method::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let what = if what.is_empty() {
                    "every request".to_owned()
                } else {
                    what.join(", ")
                };
                format!("gate  {methods:<12} {what}  (pre_rule {})", gate.name)
            })
            .collect()
    }
}

impl Gate {
    fn applies(&self, method: &Method, path: Option<&str>, client: IpAddr) -> bool {
        let path_ok = match path {
            None => true,
            Some(path) => {
                self.exact.as_deref().is_none_or(|exact| path == exact)
                    && self
                        .prefix
                        .as_deref()
                        .is_none_or(|prefix| path.starts_with(prefix))
            }
        };
        path_ok
            && (self.methods.is_empty() || self.methods.contains(method))
            && (self.ip_in.is_empty() || self.ip_in.iter().any(|net| net.contains(&client)))
            && !self.ip_not_in.iter().any(|net| net.contains(&client))
    }

    fn passes(&self, headers: &HeaderMap, client_cert: bool) -> bool {
        match &self.check {
            Check::Deny => false,
            Check::ClientCert => client_cert,
            Check::Header(name, expected) => {
                let mut values = headers.get_all(name).iter();
                match (values.next(), values.next()) {
                    (Some(value), None) => constant_time_eq(value.as_bytes(), expected),
                    _ => false,
                }
            }
        }
    }
}

/// Compares without stopping at the first difference, so timing does not reveal how much
/// of a secret was guessed (the length still shows).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn join(nets: &[IpNet]) -> String {
    nets.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ")
}
