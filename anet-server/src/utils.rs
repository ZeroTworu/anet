use crate::client_registry::ClientRegistry;
use base64::{Engine as _, engine::general_purpose};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use std::net::Ipv4Addr;
use std::sync::Arc;

#[inline]
pub fn generate_seid() -> String {
    let mut rng = UnwrapErr(SysRng);
    let mut session_id = [0u8; 16];
    rng.fill_bytes(&mut session_id);
    // Используем безопасный URL-алфавит без падинга
    general_purpose::URL_SAFE_NO_PAD.encode(session_id)
}

#[inline]
pub fn extract_ip_dst(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 20 {
        return None;
    }

    if (pkt[0] >> 4) != 4 {
        return None;
    }

    Some(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))
}

#[inline]
pub fn generate_unique_nonce_prefix(registry: Arc<ClientRegistry>) -> [u8; 4] {
    let mut rng = UnwrapErr(SysRng);
    loop {
        let mut prefix = [0u8; 4];
        rng.fill_bytes(&mut prefix);
        if registry.get_by_prefix(&prefix).is_none() {
            return prefix;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_pool::IpPool;

    #[test]
    fn generate_seid_produces_unique_16byte_url_safe_tokens() {
        let a = generate_seid();
        let b = generate_seid();
        assert_ne!(a, b);
        assert_eq!(a.len(), 22);
        assert!(!a.contains('='));
        let decoded = general_purpose::URL_SAFE_NO_PAD
            .decode(&a)
            .expect("seid must decode as url-safe no-pad base64");
        assert_eq!(decoded.len(), 16);
    }

    #[test]
    fn extract_ip_dst_handles_ipv4_ipv6_and_short_packets() {
        let mut ipv4 = [0u8; 20];
        ipv4[0] = 0x45;
        ipv4[16..20].copy_from_slice(&[10, 8, 0, 42]);
        assert_eq!(extract_ip_dst(&ipv4), Some(Ipv4Addr::new(10, 8, 0, 42)));

        let mut ipv6 = [0u8; 40];
        ipv6[0] = 0x60;
        assert_eq!(extract_ip_dst(&ipv6), None);
        assert_eq!(extract_ip_dst(&ipv4[..19]), None);
    }

    #[test]
    fn generate_unique_nonce_prefix_returns_unused_4_bytes() {
        let registry = Arc::new(ClientRegistry::new(IpPool::new(
            "10.10.0.0".parse().unwrap(),
            "255.255.255.0".parse().unwrap(),
            "10.10.0.1".parse().unwrap(),
            "10.10.0.2".parse().unwrap(),
            1400,
        )));
        let p1 = generate_unique_nonce_prefix(registry.clone());
        let p2 = generate_unique_nonce_prefix(registry.clone());
        assert!(registry.get_by_prefix(&p1).is_none());
        assert!(registry.get_by_prefix(&p2).is_none());
        assert_ne!(p1, p2);
    }
}
