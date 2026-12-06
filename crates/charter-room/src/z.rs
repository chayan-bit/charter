use charter_crypto::Hash32;

/// A nid or room id as Charter prints it: `z` + base58.
pub fn z(h: &Hash32) -> String {
    format!("z{}", bs58::encode(h).into_string())
}

pub fn parse_z(s: &str) -> Option<Hash32> {
    bs58::decode(s.strip_prefix('z')?)
        .into_vec()
        .ok()?
        .try_into()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_junk() {
        let h = [7u8; 32];
        assert_eq!(parse_z(&z(&h)), Some(h));
        assert_eq!(parse_z("x123"), None);
        assert_eq!(parse_z("z111"), None);
    }
}
