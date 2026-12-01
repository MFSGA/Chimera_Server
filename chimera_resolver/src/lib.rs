mod compiled_dns;
mod resolver;

pub use compiled_dns::{CompiledDnsServer, DnsQueryStrategy, DnsServerTransport};
pub use resolver::{
    HostRuleValue, NativeResolver, NativeResolverOptions, Resolver,
    resolve_single_address,
};
