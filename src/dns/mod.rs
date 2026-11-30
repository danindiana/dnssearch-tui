pub mod resolver;
pub mod wire;

pub use resolver::{DnsClient, DnsError, MockDnsServer, parse_resolv_conf, parse_resolvers};
pub use wire::{MxRecord, RecordData, RecordType};
