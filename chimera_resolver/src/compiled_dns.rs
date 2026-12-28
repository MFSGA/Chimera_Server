/// Xray's DNS query-family selection for the supported plain UDP/TCP resolver.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsQueryStrategy {
    #[default]
    UseIp,
    UseIpv4,
    UseIpv6,
    UseSystem,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsServerTransport {
    #[default]
    Udp,
    Tcp,
}

/// Validated nameserver settings consumed by the runtime resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledDnsServer {
    pub address: std::net::SocketAddr,
    pub transport: DnsServerTransport,
    pub client_ip: Option<std::net::IpAddr>,
    pub query_strategy: Option<DnsQueryStrategy>,
    pub domains: Vec<String>,
    pub skip_fallback: bool,
    pub final_query: bool,
    pub timeout_ms: Option<u64>,
    pub expected_ips: Vec<String>,
    pub expected_ips_prefer: bool,
    pub unexpected_ips: Vec<String>,
    pub unexpected_ips_prefer: bool,
}
