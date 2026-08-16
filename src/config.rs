//! Command-line configuration and Stratum endpoint parsing.

use std::{fmt, str::FromStr};

use clap::Parser;

/// Command-line arguments for the miner.
#[derive(Parser)]
#[command(name = "cpu-miner", version, about)]
pub struct Cli {
    /// ZIP-301 pool endpoint.
    #[arg(
        long,
        env = "CPU_MINER_SERVER",
        default_value = "stratum+tcp://127.0.0.1:3334"
    )]
    pub server: Endpoint,

    /// Pool worker name, usually ADDRESS.WORKER.
    #[arg(long, env = "CPU_MINER_USER", required_unless_present = "benchmark")]
    pub user: Option<String>,

    /// Pool worker password.
    #[arg(long, env = "CPU_MINER_PASSWORD", default_value = "x")]
    pub password: String,

    /// Number of CPU solver workers. Each worker uses about 144 MB.
    #[arg(long, short = 't', env = "CPU_MINER_THREADS", default_value_t = 1)]
    pub threads: usize,

    /// Run the Equihash solver locally instead of connecting to a pool.
    #[arg(long)]
    pub benchmark: bool,
}

/// A plaintext ZIP-301 Stratum endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    /// Returns the host sent in `mining.subscribe`.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns a host-and-port string suitable for logging.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl FromStr for Endpoint {
    type Err = EndpointError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let authority = value.strip_prefix("stratum+tcp://").unwrap_or(value);
        if authority.contains("://") {
            return Err(EndpointError::UnsupportedScheme);
        }

        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, port) = bracketed
                .split_once("]:")
                .ok_or(EndpointError::MissingPort)?;
            (host, port)
        } else {
            authority
                .rsplit_once(':')
                .ok_or(EndpointError::MissingPort)?
        };

        if host.is_empty() {
            return Err(EndpointError::MissingHost);
        }

        let port = port
            .parse()
            .ok()
            .filter(|port| *port != 0)
            .ok_or(EndpointError::InvalidPort)?;
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "stratum+tcp://{}", self.authority())
    }
}

/// Errors returned while parsing a Stratum endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EndpointError {
    /// Only plaintext ZIP-301 TCP is currently supported.
    #[error("unsupported scheme; use stratum+tcp://")]
    UnsupportedScheme,
    /// The endpoint does not contain a host.
    #[error("endpoint host is empty")]
    MissingHost,
    /// The endpoint does not contain a port.
    #[error("endpoint must include a port")]
    MissingPort,
    /// The endpoint port is not a valid non-zero `u16`.
    #[error("endpoint port is invalid")]
    InvalidPort,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hostname_and_ipv6_endpoints() {
        let endpoint: Endpoint = "stratum+tcp://pool.example:3334".parse().expect("valid");
        assert_eq!(endpoint.host(), "pool.example");
        assert_eq!(endpoint.port(), 3334);

        let endpoint: Endpoint = "[::1]:3334".parse().expect("valid");
        assert_eq!(endpoint.host(), "::1");
        assert_eq!(endpoint.authority(), "[::1]:3334");
    }

    #[test]
    fn rejects_unsupported_or_incomplete_endpoints() {
        assert_eq!(
            "stratum+ssl://pool.example:3334"
                .parse::<Endpoint>()
                .expect_err("TLS is unsupported"),
            EndpointError::UnsupportedScheme
        );
        assert_eq!(
            "pool.example"
                .parse::<Endpoint>()
                .expect_err("port is required"),
            EndpointError::MissingPort
        );
    }
}
