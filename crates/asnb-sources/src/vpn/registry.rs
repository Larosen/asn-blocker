//! The 20 providers, in the registry order of the Python code (inventory D-3.6: `vpn_near` and the UI depend on it).

use std::time::Duration;

/// How a provider's server list is read. The variants are the Python classes of `app/sources.py`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    NordVpn,
    Mullvad,
    Surfshark,
    Ivpn,
    Pia,
    AirVpn,
    ProtonVpn,
    Windscribe,
    /// A zip of OpenVPN configs: [`super::ipvanish_names`] and [`super::ipvanish_rows`], not `parse`.
    IpVanish,
    Privado,
    Ovpn,
    /// The gluetun project's server data; the argument is its file name (without `.json`, spaces as in Python).
    Gluetun(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    /// Shown in the UI.
    pub note: &'static str,
    /// Known ASN of the exit IPs, a hint in the UI.
    pub exit_asn: Option<u32>,
    /// Providers that list hostnames: only names in their own domain are resolved.
    pub host_suffix: Option<&'static str>,
    pub url: &'static str,
    pub timeout: Duration,
    pub format: Format,
}

const GLUETUN_NOTE: &str = "Server IPs collected by the gluetun project (third party, updated about monthly); \
                            locations may be virtual.";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

const fn simple(
    id: &'static str,
    name: &'static str,
    note: &'static str,
    url: &'static str,
    format: Format,
) -> Provider {
    Provider {
        id,
        name,
        note,
        exit_asn: None,
        host_suffix: None,
        url,
        timeout: DEFAULT_TIMEOUT,
        format,
    }
}

const fn gluetun(id: &'static str, name: &'static str, file: &'static str, url: &'static str) -> Provider {
    simple(id, name, GLUETUN_NOTE, url, Format::Gluetun(file))
}

pub static PROVIDERS: [Provider; 20] = [
    Provider {
        exit_asn: Some(207_137),
        timeout: Duration::from_secs(180),
        ..simple(
            "nordvpn",
            "NordVPN",
            "api.nordvpn.com – lists the servers' entry IPs. The exit IP often differs: a neighbouring address in the \
             same /24, or an address in AS207137 (PacketHub).",
            "https://api.nordvpn.com/v1/servers?limit=20000&fields[servers.station]=&fields[servers.ips.ip.ip]=&fields[servers.locations.country.code]=&fields[servers.locations.country.name]=",
            Format::NordVpn,
        )
    },
    simple(
        "mullvad",
        "Mullvad",
        "api.mullvad.net/www/relays/all/",
        "https://api.mullvad.net/www/relays/all/",
        Format::Mullvad,
    ),
    Provider {
        host_suffix: Some(".surfshark.com"),
        ..simple(
            "surfshark",
            "Surfshark",
            "api.surfshark.com – hostnames only, IPs resolved via DNS.",
            "https://api.surfshark.com/v4/server/clusters/generic",
            Format::Surfshark,
        )
    },
    simple(
        "ivpn",
        "IVPN",
        "api.ivpn.net/v5/servers.json",
        "https://api.ivpn.net/v5/servers.json",
        Format::Ivpn,
    ),
    simple(
        "pia",
        "Private Internet Access",
        "serverlist.piaservers.net (JSON + signature)",
        "https://serverlist.piaservers.net/vpninfo/servers/v6",
        Format::Pia,
    ),
    simple(
        "airvpn",
        "AirVPN",
        "airvpn.org/api/status/",
        "https://airvpn.org/api/status/",
        Format::AirVpn,
    ),
    simple(
        "protonvpn",
        "Proton VPN",
        "Exit IPs from github.com/tn3w/ProtonVPN-IPs (third party, updated daily) – Proton's own API needs a login.",
        "https://raw.githubusercontent.com/tn3w/ProtonVPN-IPs/master/protonvpn_logicals.json",
        Format::ProtonVpn,
    ),
    simple(
        "windscribe",
        "Windscribe",
        "assets.windscribe.com – connection IPs of every node (three per node).",
        "https://assets.windscribe.com/serverlist/mob-v2/1/0",
        Format::Windscribe,
    ),
    Provider {
        host_suffix: Some(".ipvanish.com"),
        timeout: Duration::from_secs(120),
        ..simple(
            "ipvanish",
            "IPVanish",
            "configs.ipvanish.com OpenVPN configs (~5 MB) – hostnames, IPs resolved via DNS. If IPVanish refuses the \
             download (it blocks some data center networks), the gluetun project's server data is used instead.",
            "https://configs.ipvanish.com/openvpn/v2.6.0-0/configs.zip",
            Format::IpVanish,
        )
    },
    simple(
        "privado",
        "PrivadoVPN",
        "privadovpn.com server export.",
        "https://privadovpn.com/apps/servers_export.json",
        Format::Privado,
    ),
    simple(
        "ovpn",
        "OVPN",
        "ovpn.com client API.",
        "https://www.ovpn.com/v2/api/client/entry",
        Format::Ovpn,
    ),
    gluetun(
        "purevpn",
        "PureVPN",
        "purevpn",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/purevpn.json",
    ),
    gluetun(
        "expressvpn",
        "ExpressVPN",
        "expressvpn",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/expressvpn.json",
    ),
    gluetun(
        "cyberghost",
        "CyberGhost",
        "cyberghost",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/cyberghost.json",
    ),
    gluetun(
        "torguard",
        "TorGuard",
        "torguard",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/torguard.json",
    ),
    gluetun(
        "privatevpn",
        "PrivateVPN",
        "privatevpn",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privatevpn.json",
    ),
    gluetun(
        "vyprvpn",
        "VyprVPN",
        "vyprvpn",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/vyprvpn.json",
    ),
    gluetun(
        "fastestvpn",
        "FastestVPN",
        "fastestvpn",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/fastestvpn.json",
    ),
    gluetun(
        "vpnunlimited",
        "VPN Unlimited",
        "vpn unlimited",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/vpn%20unlimited.json",
    ),
    gluetun(
        "vpnsecure",
        "VPNSecure",
        "vpnsecure",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/vpnsecure.json",
    ),
];

/// The provider with this id.
pub fn provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}
