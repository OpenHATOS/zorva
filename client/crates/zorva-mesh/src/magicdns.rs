//! Local answers for names in the private mesh.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use zorva_core::DnsRecord;

/// Shares the last applied mesh DNS records with the protection DNS listener.
#[derive(Debug, Default)]
pub struct MeshDnsAnswers(std::sync::RwLock<MagicDnsResolver>);

impl MeshDnsAnswers {
    /// Replaces the answers with the records from a verified map.
    pub fn replace(&self, records: &[DnsRecord]) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            MagicDnsResolver::from_records(records);
    }
}

impl zorva_protect::network::dns::LocalDnsAnswers for MeshDnsAnswers {
    fn answer(&self, name: &str, packet: &[u8]) -> Option<Vec<u8>> {
        if name != "mesh.internal" && !name.ends_with(".mesh.internal") {
            return None;
        }
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .handle_dns_query(packet)
    }
}

/// In-memory `MagicDNS` stub resolver backed by signed [`DnsRecord`]s.
#[derive(Debug, Clone, Default)]
pub struct MagicDnsResolver {
    by_fqdn: HashMap<String, DnsRecord>,
    by_ipv4: HashMap<Ipv4Addr, String>,
}

impl MagicDnsResolver {
    /// Builds a resolver table from [`DnsRecord`] entries.
    #[must_use]
    pub fn from_records(records: &[DnsRecord]) -> Self {
        let mut by_fqdn = HashMap::with_capacity(records.len());
        let mut by_ipv4 = HashMap::with_capacity(records.len());
        for rec in records {
            let key = rec.fqdn.trim_end_matches('.').to_ascii_lowercase();
            by_ipv4.insert(rec.ipv4, key.clone());
            by_fqdn.insert(key, rec.clone());
        }
        Self { by_fqdn, by_ipv4 }
    }

    /// Resolves an `A` record for `fqdn`.
    #[must_use]
    pub fn resolve_a(&self, fqdn: &str) -> Option<Ipv4Addr> {
        let key = fqdn.trim_end_matches('.').to_ascii_lowercase();
        self.by_fqdn.get(&key).map(|r| r.ipv4)
    }

    /// Resolves an `AAAA` record for `fqdn`.
    #[must_use]
    pub fn resolve_aaaa(&self, fqdn: &str) -> Option<Ipv6Addr> {
        let key = fqdn.trim_end_matches('.').to_ascii_lowercase();
        self.by_fqdn.get(&key).and_then(|r| r.ipv6)
    }

    /// Resolves a reverse `PTR` name for `ip`.
    #[must_use]
    pub fn resolve_ptr(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ipv4.get(&ip).map(String::as_str)
    }

    /// Handles a raw UDP DNS query packet (`A` or `AAAA`) and builds a wire-format DNS response.
    #[must_use]
    pub fn handle_dns_query(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 12 {
            return None;
        }
        let (qname, qname_end) = parse_dns_qname(packet, 12)?;
        if packet.len() < qname_end + 4 {
            return None;
        }
        let qtype = u16::from_be_bytes([packet[qname_end], packet[qname_end + 1]]);
        let question_end = qname_end + 4;

        let mut resp = Vec::with_capacity(packet.len() + 32);
        // Header: copy ID, QR=1|RD|RA, QDCOUNT=1, ANCOUNT=0/1
        resp.extend_from_slice(&packet[0..2]);
        let answer_bytes: Option<Vec<u8>> = match qtype {
            1 => self.resolve_a(&qname).map(|ip| ip.octets().to_vec()),
            28 => self.resolve_aaaa(&qname).map(|ip| ip.octets().to_vec()),
            _ => None,
        };
        let rcode: u16 = if self.by_fqdn.contains_key(&qname.to_ascii_lowercase()) {
            0
        } else {
            3
        };
        let flags: u16 = 0x8180 | rcode;
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&u16::from(answer_bytes.is_some()).to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
        resp.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT
        resp.extend_from_slice(&packet[12..question_end]);

        if let Some(rdata) = answer_bytes {
            resp.extend_from_slice(&0xC00C_u16.to_be_bytes()); // Pointer to QNAME at offset 12
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&1_u16.to_be_bytes()); // IN
            resp.extend_from_slice(&0_u32.to_be_bytes()); // Grant changes take effect on the next lookup.
            resp.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(0).to_be_bytes());
            resp.extend_from_slice(&rdata);
        }

        Some(resp)
    }
}

fn parse_dns_qname(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut idx = start;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*packet.get(idx)?);
        idx += 1;
        if len == 0 {
            break;
        }
        let end = idx + len;
        let slice = packet.get(idx..end)?;
        labels.push(String::from_utf8_lossy(slice).into_owned());
        idx = end;
    }
    Some((labels.join("."), idx))
}

/// Trait abstracting `systemd-resolved` split-DNS configuration on `wg-mdm0`.
pub trait SplitDnsExecutor: Send + Sync {
    /// Sets link DNS server and routing-only domain (`~<org_domain>`) on `interface`.
    ///
    /// # Errors
    ///
    /// Returns an error string if configuring `systemd-resolved` fails.
    fn configure_split_dns(
        &self,
        interface: &str,
        stub_ip: Ipv4Addr,
        routing_domain: &str,
    ) -> Result<(), String>;
}

/// Real Fedora 45 `resolvectl` split-DNS executor (never called in host unit tests).
#[derive(Debug, Default)]
pub struct SystemSplitDnsExecutor;

impl SplitDnsExecutor for SystemSplitDnsExecutor {
    fn configure_split_dns(
        &self,
        interface: &str,
        stub_ip: Ipv4Addr,
        routing_domain: &str,
    ) -> Result<(), String> {
        let dns_status = Command::new("resolvectl")
            .args(["dns", interface, &stub_ip.to_string()])
            .status()
            .map_err(|err| format!("failed to run resolvectl dns: {err}"))?;
        if !dns_status.success() {
            return Err("resolvectl dns exited non-zero".to_owned());
        }
        let domain_arg = format!("~{}", routing_domain.trim_start_matches('~'));
        let dom_status = Command::new("resolvectl")
            .args(["domain", interface, &domain_arg])
            .status()
            .map_err(|err| format!("failed to run resolvectl domain: {err}"))?;
        if dom_status.success() {
            Ok(())
        } else {
            Err("resolvectl domain exited non-zero".to_owned())
        }
    }
}

/// Configures `systemd-resolved` routing-only split-DNS for `org_domain` on `interface`.
///
/// # Errors
///
/// Returns an error string if `exec.configure_split_dns` fails.
pub fn reconcile_split_dns(
    exec: &dyn SplitDnsExecutor,
    interface: &str,
    stub_ip: Ipv4Addr,
    org_domain: &str,
) -> Result<(), String> {
    exec.configure_split_dns(interface, stub_ip, org_domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockSplitDns {
        calls: Mutex<Vec<(String, Ipv4Addr, String)>>,
    }

    impl SplitDnsExecutor for MockSplitDns {
        fn configure_split_dns(
            &self,
            interface: &str,
            stub_ip: Ipv4Addr,
            routing_domain: &str,
        ) -> Result<(), String> {
            self.calls.lock().expect("lock").push((
                interface.to_owned(),
                stub_ip,
                routing_domain.to_owned(),
            ));
            Ok(())
        }
    }

    fn build_a_query(fqdn: &str) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in fqdn.split('.') {
            pkt.push(u8::try_from(label.len()).expect("label len"));
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&1_u16.to_be_bytes()); // QTYPE=A
        pkt.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS=IN
        pkt
    }

    #[test]
    fn resolves_a_aaaa_ptr_and_wire_dns_packets() {
        let resolver = MagicDnsResolver::from_records(&[DnsRecord {
            fqdn: "ws-01.corp.internal".to_owned(),
            ipv4: Ipv4Addr::new(100, 64, 0, 10),
            ipv6: Some("fd7a::a".parse().expect("v6")),
        }]);

        assert_eq!(
            resolver.resolve_a("ws-01.corp.internal."),
            Some(Ipv4Addr::new(100, 64, 0, 10))
        );
        assert_eq!(
            resolver.resolve_ptr(Ipv4Addr::new(100, 64, 0, 10)),
            Some("ws-01.corp.internal")
        );

        let query = build_a_query("ws-01.corp.internal");
        let resp = resolver.handle_dns_query(&query).expect("dns response");
        assert_eq!(resp[6..8], 1_u16.to_be_bytes()); // ANCOUNT=1
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 10]);

        let nx = resolver
            .handle_dns_query(&build_a_query("missing.corp.internal"))
            .expect("nxdomain");
        assert_eq!(nx[3] & 0x0f, 3); // NXDOMAIN
    }

    #[test]
    fn exposes_only_the_mesh_zone_and_removes_revoked_records() {
        use zorva_protect::network::dns::LocalDnsAnswers as _;

        let answers = MeshDnsAnswers::default();
        let name = "peer.mesh.internal";
        answers.replace(&[DnsRecord {
            fqdn: name.to_owned(),
            ipv4: Ipv4Addr::new(100, 64, 0, 20),
            ipv6: None,
        }]);
        let packet = build_a_query(name);
        assert_eq!(
            answers.answer(name, &packet).expect("mesh answer")[3] & 0x0f,
            0
        );
        assert!(answers.answer("public.example.com", &packet).is_none());
        answers.replace(&[]);
        assert_eq!(
            answers.answer(name, &packet).expect("local NXDOMAIN")[3] & 0x0f,
            3
        );
    }

    #[test]
    fn configures_routing_only_split_dns() {
        let exec = MockSplitDns::default();
        reconcile_split_dns(
            &exec,
            "wg-mdm0",
            Ipv4Addr::new(100, 64, 0, 10),
            "corp.internal",
        )
        .expect("split dns");
        assert_eq!(
            *exec.calls.lock().expect("lock"),
            vec![(
                "wg-mdm0".to_owned(),
                Ipv4Addr::new(100, 64, 0, 10),
                "corp.internal".to_owned()
            )]
        );
    }
}
