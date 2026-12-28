use sha2::{Digest, Sha256};

use super::{
    CompiledCondition, CompiledPredicate, CompiledRoute, RouteAction, domain::DomainMatcherKey,
};

/// Hash the policy's semantic inputs without depending on derived compiler state.
pub(super) fn policy(
    routes: &[CompiledRoute],
    domain_keys: &[DomainMatcherKey],
    fallback: &RouteAction,
    geo_fingerprint: [u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"honk.routing-policy.v2\0");
    let mut encoder = Encoder { hash: &mut hash };
    encode_action(&mut encoder, fallback);
    encoder.fixed(&geo_fingerprint);
    encoder.list(routes, encode_route);
    encoder.list(domain_keys, encode_domain_key);
    hash.finalize().into()
}

struct Encoder<'a> {
    hash: &'a mut Sha256,
}

impl Encoder<'_> {
    fn tag(&mut self, value: u8) {
        self.hash.update([value]);
    }

    fn bool(&mut self, value: bool) {
        self.hash.update([u8::from(value)]);
    }

    fn u8(&mut self, value: u8) {
        self.hash.update([value]);
    }

    fn u16(&mut self, value: u16) {
        self.hash.update(value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.hash.update(value.to_le_bytes());
    }

    fn fixed(&mut self, value: &[u8]) {
        self.hash.update(value);
    }

    fn bytes(&mut self, value: &[u8]) {
        self.hash.update((value.len() as u64).to_le_bytes());
        self.hash.update(value);
    }

    fn string(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn list<T>(&mut self, values: &[T], mut encode: impl FnMut(&mut Self, &T)) {
        self.hash.update((values.len() as u64).to_le_bytes());
        for value in values {
            encode(self, value);
        }
    }
}

fn encode_route(encoder: &mut Encoder<'_>, route: &CompiledRoute) {
    encoder.u32(route.id);
    encoder.string(&route.name);
    encoder.string(&route.rule_type);
    encoder.string(&route.rule_payload);
    encoder.u32(route.priority);
    encoder.list(&route.conditions, encode_condition);
    encode_action(encoder, &route.action);
}

fn encode_action(encoder: &mut Encoder<'_>, action: &RouteAction) {
    encoder.string(&action.outbound);
    encoder.bool(action.must);
    encoder.u32(action.mark.map_or(0, crate::DirectMark::get));
}

fn encode_condition(encoder: &mut Encoder<'_>, condition: &CompiledCondition) {
    encoder.bool(condition.not);
    match &condition.predicate {
        CompiledPredicate::Domain(id) => {
            encoder.tag(0);
            encoder.u32(*id);
        }
        CompiledPredicate::DestinationIp(matcher) => {
            encoder.tag(1);
            encode_ip_nets(encoder, matcher.nets());
        }
        CompiledPredicate::SourceIp(matcher) => {
            encoder.tag(2);
            encode_ip_nets(encoder, matcher.nets());
        }
        CompiledPredicate::DestinationPort(ranges) => {
            encoder.tag(3);
            encoder.list(ranges, |encoder, range| {
                encoder.u16(range.start);
                encoder.u16(range.end);
            });
        }
        CompiledPredicate::SourcePort(ranges) => {
            encoder.tag(4);
            encoder.list(ranges, |encoder, range| {
                encoder.u16(range.start);
                encoder.u16(range.end);
            });
        }
        CompiledPredicate::Protocol(mask) => {
            encoder.tag(5);
            encoder.u8(*mask);
        }
        CompiledPredicate::IpVersion(mask) => {
            encoder.tag(6);
            encoder.u8(*mask);
        }
        CompiledPredicate::Dscp(values) => {
            encoder.tag(7);
            encoder.list(values, |encoder, value| encoder.u8(*value));
        }
        CompiledPredicate::ProcessName(patterns) => {
            encoder.tag(8);
            encoder.list(patterns, |encoder, pattern| encoder.string(pattern));
        }
        CompiledPredicate::Mac(macs) => {
            encoder.tag(9);
            encoder.list(macs, |encoder, mac| encoder.fixed(mac));
        }
    }
}

fn encode_ip_nets(encoder: &mut Encoder<'_>, nets: &[ipnet::IpNet]) {
    encoder.list(nets, |encoder, net| {
        let address = net.addr();
        match address {
            std::net::IpAddr::V4(address) => {
                encoder.tag(4);
                encoder.fixed(&address.octets());
            }
            std::net::IpAddr::V6(address) => {
                encoder.tag(6);
                encoder.fixed(&address.octets());
            }
        }
        encoder.u8(net.prefix_len());
    });
}

fn encode_domain_key(encoder: &mut Encoder<'_>, key: &DomainMatcherKey) {
    encoder.list(key, |encoder, (tag, alternative)| {
        encoder.u8(*tag);
        encoder.string(alternative);
    });
}

