use std::net::{IpAddr, Ipv4Addr};
use flit_routing::{CompiledPredicate, ConnectionInfo, DirectMark, Router};

#[test]
fn compiles_dae_rules_and_evaluates_mac_domain_ip_and_direct_mark() {
    let dae = r#"
global {}
node {
  bwg: 'flit://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@bwg.wwa.im:443#bwg'
}
group {
  Proxy { filter: name(bwg) }
}
routing {
  mac('4e:fe:51:3e:16:95') && domain(suffix: x.com) -> Proxy(must)
  pname(oxidns) -> direct(must, mark: 0x10)
  dip(223.5.5.5/32) -> direct
  fallback: Proxy
}
"#;
    let cfg = honk_config::parser::parse_dae_config(dae).expect("parse dae");
    let router = Router::from_config(&cfg.routing).expect("build router");
    assert_eq!(router.route_count(), 3);
    assert!(router.compiled_routes().iter().any(|r| {
        r.conditions.iter().any(|c| matches!(c.predicate, CompiledPredicate::Mac(_)))
    }));

    let x_flow = ConnectionInfo {
        domain: Some("video.x.com".into()),
        dst_ip: IpAddr::V4(Ipv4Addr::new(104, 244, 42, 1)),
        dst_port: 443,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 28)),
        src_port: 54321,
        protocol: "tcp",
        process_name: None,
        mac: Some("4E-FE-51-3E-16-95".into()),
        dscp: None,
    };
    let (act, hit) = router.route_action(&x_flow);
    assert_eq!(act.outbound, "Proxy");
    assert!(act.must);
    assert!(hit.is_some());
    assert!(!router.compiled_routes()[hit.unwrap().rule_id as usize].expression.is_empty());

    let dns_flow = ConnectionInfo {
        domain: None,
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        dst_port: 53,
        src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        src_port: 50000,
        protocol: "udp",
        process_name: Some("oxidns".into()),
        mac: None,
        dscp: None,
    };
    let (dns_act, _) = router.route_action(&dns_flow);
    assert_eq!(dns_act.outbound, "direct");
    assert_eq!(dns_act.mark, DirectMark::new(0x10));
}
