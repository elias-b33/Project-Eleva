#![no_main]

use eleva_core::{MAX_SUPPLY_ATOMIC, format_elv, parse_elv};
use eleva_crypto::{ADDRESS_VERSION_V1, Address};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Raw binary address parsing (both non-genesis and genesis modes) must never panic.
    let _ = Address::try_from_slice(data, false);
    let _ = Address::try_from_slice(data, true);

    // 2. BIP-350 Bech32m address decoding and pure-integer ELV parsing on arbitrary UTF-8.
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok((net, addr)) = Address::from_bech32m(s) {
            assert!(!addr.is_zero(), "Bech32m must never decode the zero address");
            assert_eq!(addr.version(), ADDRESS_VERSION_V1);
            let canonical = addr
                .to_bech32m(net)
                .expect("decoded non-zero address must re-encode");
            assert_eq!(Address::from_bech32m(&canonical), Ok((net, addr)));
        }

        if let Ok(atomic) = parse_elv(s) {
            assert!(atomic <= MAX_SUPPLY_ATOMIC);
            let formatted = format_elv(atomic);
            let numeric = formatted.trim_end_matches(" ELV");
            assert_eq!(parse_elv(numeric), Ok(atomic));
        }
    }
});
