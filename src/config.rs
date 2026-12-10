use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU16, NonZeroU32, NonZeroUsize};
use std::path::PathBuf;

/// Negotiated UDP MTU bounded to RakNet v11's safe floor and ceiling.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub struct Mtu(u16);

impl Mtu {
    pub const MIN: u16 = 400;
    pub const MAX: u16 = 1492;
    pub const UDP_IP_OVERHEAD: u16 = 28;

    /// Clamps any peer-proposed MTU into `[400, 1492]`.
    #[must_use]
    pub const fn clamp(raw: u16) -> Self {
        if raw < Self::MIN {
            Self(Self::MIN)
        } else if raw > Self::MAX {
            Self(Self::MAX)
        } else {
            Self(raw)
        }
    }

    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Maximum RakNet frame payload carried per UDP datagram after IP/UDP + datagram headers.
    #[must_use]
    pub const fn payload_limit(self) -> usize {
        self.0.saturating_sub(Self::UDP_IP_OVERHEAD + 36) as usize
    }
}

/// Non-zero cap on active RakNet sessions.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MaxPeers(NonZeroU16);

impl MaxPeers {
    #[must_use]
    pub const fn new(value: NonZeroU16) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn get(self) -> usize {
        self.0.get() as usize
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ServerGuid(pub i64);

/// MOTD string sanitized at construction so `;` cannot corrupt Bedrock's pong fields.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct Motd(String);

impl Motd {
    #[must_use]
    pub fn new(raw: &str) -> Self {
        Self(raw.replace(';', ","))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub motd: Motd,
    pub sub_motd: Motd,
    pub level_name: Motd,
    pub gamemode: &'static str,
    pub game_type: i32,
    pub max_peers: MaxPeers,
    pub server_guid: ServerGuid,
    pub protocol_version: u32,
    pub version_name: &'static str,
    pub mtu_cap: Mtu,
    pub channel_capacity: NonZeroUsize,
    pub world_dir: PathBuf,
    pub autosave_secs: NonZeroU32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 19132),
            motd: Motd::new("Rock Bedrock Server"),
            sub_motd: Motd::new("Pure Rust Sans-I/O"),
            level_name: Motd::new("world"),
            gamemode: "Survival",
            game_type: 0,
            max_peers: MaxPeers::new(NonZeroU16::MIN.saturating_add(19)),
            server_guid: ServerGuid(0x726F_636B_5F76_3031),
            protocol_version: 2259,
            version_name: "1.26.70",
            mtu_cap: Mtu::clamp(1400),
            channel_capacity: NonZeroUsize::MIN.saturating_add(1023),
            world_dir: PathBuf::from("world"),
            autosave_secs: NonZeroU32::MIN.saturating_add(59),
        }
    }
}

impl Config {
    /// Formats Bedrock's `MCPE;...` discovery string; field 9 must stay `1` or clients drop pongs.
    pub fn format_pong(&self, online: usize, dst: &mut String) {
        dst.clear();
        let port = self.bind_addr.port();
        let _ = write!(
            dst,
            "MCPE;{};{};{};{};{};{};{};{};1;{};{};0;0;",
            self.motd.as_str(),
            self.protocol_version,
            self.version_name,
            online,
            self.max_peers.get(),
            self.server_guid.0,
            self.sub_motd.as_str(),
            self.gamemode,
            port,
            port,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motd_sanitizes_semicolons_and_pong_keeps_field_9() {
        let cfg = Config {
            motd: Motd::new("rock;alpha;1"),
            sub_motd: Motd::new("sub;line"),
            ..Config::default()
        };
        let mut out = String::new();
        cfg.format_pong(3, &mut out);
        let fields: Vec<&str> = out.split(';').collect();
        assert_eq!(fields[1], "rock,alpha,1");
        assert_eq!(fields[2], "2259");
        assert_eq!(fields[4], "3");
        assert_eq!(fields[7], "sub,line");
        assert_eq!(fields[9], "1");
    }

    #[test]
    fn mtu_clamps_bounds() {
        assert_eq!(Mtu::clamp(64).raw(), Mtu::MIN);
        assert_eq!(Mtu::clamp(1400).raw(), 1400);
        assert_eq!(Mtu::clamp(9000).raw(), Mtu::MAX);
    }
}
