use crate::layout::DEFAULT_BPF_PIN_DIR;
use crate::postgres_tls::PostgresUrl;
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

const POSTGRES_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Detected {
    pub hostname: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub xdp_maps_pinned: bool,
    pub xdp_interfaces: Vec<String>,
    /// The interface of the default route, which is what XDP should filter.
    pub uplink: Option<String>,
    pub attach_command: Option<String>,
}

pub fn detect(pin_dir: &Path) -> Detected {
    let (xdp_maps_pinned, xdp_interfaces) = match crate::xdp::XdpMaps::open(pin_dir) {
        Ok(maps) => (
            true,
            maps.attached_interfaces()
                .into_iter()
                .filter_map(interface_name)
                .collect(),
        ),
        Err(_) => (false, Vec::new()),
    };
    let uplink = std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|routes| default_route_interface(&routes));
    let attach_command = uplink
        .as_ref()
        .map(|uplink| attach_command(pin_dir, uplink));
    let mut addresses: Vec<IpAddr> = crate::bans::local_addresses()
        .into_iter()
        .filter(|ip| !ip.is_loopback())
        .collect();
    addresses.sort();
    addresses.dedup();
    Detected {
        hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty()),
        addresses,
        xdp_maps_pinned,
        xdp_interfaces,
        uplink,
        attach_command,
    }
}

/// The packaged unit only knows the default pin directory.
pub fn attach_command(pin_dir: &Path, interface: &str) -> String {
    if pin_dir == Path::new(DEFAULT_BPF_PIN_DIR) {
        format!("systemctl enable --now ditchddos-xdp@{interface}")
    } else {
        let pin_dir = shell_word(&pin_dir.to_string_lossy());
        format!("ditchddos-xdp -d {pin_dir} attach {interface}")
    }
}

/// The command is pasted into a root shell, while the service account can write the path.
fn shell_word(raw: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"/._-+:@".contains(&byte);
    if !raw.is_empty() && raw.bytes().all(plain) {
        return raw.to_owned();
    }
    let quoted = crate::layout::without_controls(raw).replace('\'', r"'\''");
    format!("'{quoted}'")
}

#[cfg(unix)]
fn interface_name(index: u32) -> Option<String> {
    let mut buffer = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer holds `IF_NAMESIZE` bytes, which is what `if_indextoname` writes at most.
    let named = unsafe { libc::if_indextoname(index, buffer.as_mut_ptr()) };
    if named.is_null() {
        return None;
    }
    // SAFETY: on success the buffer holds a NUL-terminated name.
    let name = unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

#[cfg(not(unix))]
fn interface_name(index: u32) -> Option<String> {
    Some(index.to_string())
}

/// The first route to `0.0.0.0/0` in `/proc/net/route`.
fn default_route_interface(routes: &str) -> Option<String> {
    routes.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace();
        let interface = fields.next()?;
        let destination = fields.next()?;
        let mask = fields.nth(5)?;
        (destination == "00000000" && mask == "00000000").then(|| interface.to_string())
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostCheck {
    pub resolved: Vec<IpAddr>,
    /// `false` when the name resolves elsewhere or not at all: certificates cannot be issued for
    /// it, and browsers will not find the panel.
    pub points_here: bool,
}

pub async fn check_host(host: &str, local: &[IpAddr]) -> HostCheck {
    let host = host.trim();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return HostCheck {
            resolved: vec![ip],
            points_here: local.contains(&ip),
        };
    }
    let resolved: Vec<IpAddr> =
        match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, 443))).await {
            Ok(Ok(found)) => found.map(|addr| addr.ip().to_canonical()).collect(),
            _ => Vec::new(),
        };
    HostCheck {
        points_here: resolved.iter().any(|ip| local.contains(ip)),
        resolved,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PostgresCheck {
    pub server_version: String,
    pub tls: bool,
}

/// Connects the way telemetry would, so that a failed certificate check shows up here.
pub async fn test_postgres(url: &str) -> Result<PostgresCheck, String> {
    let parsed = PostgresUrl::parse(url).map_err(|err| err.to_string())?;
    let connected = async {
        let client = parsed
            .connect_spawned("setup")
            .await
            .map_err(|err| err.to_string())?;
        let row = client
            .query_one(
                "SELECT current_setting('server_version'), \
                 COALESCE((SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), false)",
                &[],
            )
            .await
            .map_err(|err| err.to_string())?;
        Ok(PostgresCheck {
            server_version: row.get(0),
            tls: row.get(1),
        })
    };
    tokio::time::timeout(POSTGRES_TIMEOUT, connected)
        .await
        .unwrap_or_else(|_| Err("no answer within 10 seconds".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_route_names_the_uplink() {
        let routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                      docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
                      ens3\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        assert_eq!(default_route_interface(routes).as_deref(), Some("ens3"));
        assert_eq!(default_route_interface("Iface\tDestination\n"), None);
    }

    #[test]
    fn the_attach_command_names_the_templated_unit() {
        assert_eq!(
            attach_command(Path::new(DEFAULT_BPF_PIN_DIR), "ens3"),
            "systemctl enable --now ditchddos-xdp@ens3"
        );
        assert_eq!(
            attach_command(Path::new("/sys/fs/bpf/other"), "ens3"),
            "ditchddos-xdp -d /sys/fs/bpf/other attach ens3"
        );
        assert_eq!(
            attach_command(Path::new("/x; reboot '\n#\x1b"), "ens3"),
            r"ditchddos-xdp -d '/x; reboot '\''\n#\u{1b}' attach ens3"
        );
    }

    #[tokio::test]
    async fn an_address_points_here_only_when_it_is_local() {
        let local: Vec<IpAddr> = vec!["192.0.2.10".parse().expect("ip")];

        assert!(check_host("192.0.2.10", &local).await.points_here);
        assert!(!check_host("198.51.100.1", &local).await.points_here);
        let unknown = check_host("does-not-exist.invalid", &local).await;
        assert!(!unknown.points_here);
        assert!(unknown.resolved.is_empty());
    }

    #[tokio::test]
    async fn an_unreachable_database_is_reported() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("free port");
        let err = test_postgres(&format!(
            "postgres://ditch@127.0.0.1:{}/ditch",
            closed.port()
        ))
        .await
        .expect_err("nothing listens");
        assert!(!err.is_empty());
        assert!(test_postgres("not a url ===").await.is_err());
    }
}
