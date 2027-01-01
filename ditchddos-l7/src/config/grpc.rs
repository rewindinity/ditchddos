use serde::{Deserialize, Serialize};

pub const MAX_GRPC_METHODS: usize = 256;

/// gRPC calls of one domain. They reach the backend over HTTP/2, in plain text for `http://`
/// backends, and are answered with gRPC errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GrpcConfig {
    pub enabled: bool,
    /// `shop.v1.Orders` for a whole service or `shop.v1.Orders/Get` for one method. Empty lets
    /// every method through. Listed ones are also exempt from Under Attack challenges, which a gRPC
    /// client cannot solve.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Of one message, in either direction of a stream only the client's.
    pub max_message_bytes: u32,
    /// Ends a call in which neither side sends anything for so long.
    pub idle_timeout_secs: u64,
    /// Calls open at once from one client (an IPv4 address or an `ipv6.client_prefix` network).
    pub max_calls_per_client: u32,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            methods: Vec::new(),
            max_message_bytes: 4 * 1024 * 1024,
            idle_timeout_secs: 300,
            max_calls_per_client: 100,
        }
    }
}

impl GrpcConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Whether `methods` names the method at `path`, as `/shop.v1.Orders/Get`.
    #[must_use]
    pub fn names(&self, path: &str) -> bool {
        let Some((service, method)) = path.strip_prefix('/').and_then(|path| path.split_once('/'))
        else {
            return false;
        };
        self.methods.iter().any(|allowed| {
            (allowed == service && !method.contains('/'))
                || allowed
                    .split_once('/')
                    .is_some_and(|allowed| allowed == (service, method))
        })
    }

    /// # Errors
    /// Says which setting of `domain` is out of range.
    pub fn validate(&self, domain: &str) -> Result<(), String> {
        let name = format!("{domain}: grpc");
        if self.methods.len() > MAX_GRPC_METHODS {
            return Err(format!(
                "{name}.methods holds more than {MAX_GRPC_METHODS} entries"
            ));
        }
        let word = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
        };
        if let Some(bad) = self.methods.iter().find(|entry| {
            let (service, method) = entry.split_once('/').unwrap_or((entry, "x"));
            !word(service) || !word(method)
        }) {
            return Err(format!(
                "{name}.methods: `{bad}` is neither a service such as shop.v1.Orders nor a method \
                 such as shop.v1.Orders/Get"
            ));
        }
        for (key, value, max) in [
            (
                "max_message_bytes",
                u64::from(self.max_message_bytes),
                1024 * 1024 * 1024,
            ),
            ("idle_timeout_secs", self.idle_timeout_secs, 86_400),
            (
                "max_calls_per_client",
                u64::from(self.max_calls_per_client),
                100_000,
            ),
        ] {
            if value == 0 || value > max {
                return Err(format!("{name}.{key} must be 1 to {max}"));
            }
        }
        Ok(())
    }
}
