// Cryptocurrency address search — only addresses whose checksum is right
//
// An address looks like any other long word of letters and digits, and pages
// are full of those: base64, file hashes, identifiers in scripts. In one
// news Archive, 96,983 words had the shape of a bitcoin address and one was
// an address. What tells them apart is the checksum every address below
// carries, made to catch typing mistakes. A word is returned only once its
// checksum is verified; nothing is ever reported on its shape alone.
//
// `search_addresses` reads the bytes once and hands each word long enough to
// three families:
//
// 1. Base58Check — bitcoin (`1…`, `3…`), litecoin (`L…`, `M…`), dash (`X…`,
//    `7…`), tron (`T…`): a number written in base 58, ending with a double
//    SHA-256.
// 2. Bech32 — bitcoin (`bc1…`) and litecoin (`ltc1…`) since 2017: base32
//    with an error-detecting code (BIP-173 and BIP-350).
// 3. Ethereum (`0x…`): 40 hex digits, the checksum written in the case of
//    their letters (EIP-55).
//
// The decoding is written out here rather than taken from a crate: each
// checksum is a few lines, worth reading. Recording *where* each address was
// seen is the caller's job (`extractor::CryptocurrencyExtractor`).

use std::ops::RangeInclusive;

use sha2::{Digest, Sha256};
use sha3::Keccak256;

/// The cryptocurrency addresses in `haystack` whose checksum is right, each
/// as `<currency>:<address>`, in order, repeated ones included.
pub fn search_addresses(haystack: &[u8]) -> Vec<String> {
    // `or_else` runs its closure only on `None`: a word is checked by the
    // next family only if it is no address of the one before.
    words(haystack)
        .filter_map(|word| {
            base58check_address(word)
                .or_else(|| bech32_address(word))
                .or_else(|| ethereum_address(word))
        })
        .collect()
}

/// The Artifact for `address`: `bitcoin:1A1z…`. The address alone doesn't
/// always say its currency; the text before the first `:` does.
fn artifact(currency: &str, address: &[u8]) -> String {
    // An address is plain ASCII, so no byte is lost converting it.
    format!("{currency}:{}", String::from_utf8_lossy(address))
}

// ---------------------------------------------------------------------------
// Words: the candidates of every family
// ---------------------------------------------------------------------------

/// The lengths of every address: the shortest and the longest are both
/// Bech32's (`BECH32_LENGTHS`).
const ADDRESS_LENGTHS: RangeInclusive<usize> = BECH32_LENGTHS;

/// Which bytes make words: ASCII letters and digits. A table, as
/// `value_table`: one lookup per byte, where `is_ascii_alphanumeric`
/// compares it with three ranges.
const WORD_BYTES: [bool; 256] = {
    let mut table = [false; 256];
    let mut byte = 0;
    while byte < table.len() {
        table[byte] = (byte as u8).is_ascii_alphanumeric();
        byte += 1;
    }
    table
};

/// The words of `haystack` as long as an address (`ADDRESS_LENGTHS`): the
/// longest runs of ASCII letters and digits.
///
/// Every address is such a word, whole: with a letter or a digit touching
/// it, it is part of a longer word, which is no address.
///
/// ## Skipping most bytes without a literal to jump to
///
/// Onions have `.onion`, which SIMD finds fast; addresses share no such
/// literal, and one WARC Archive is 3 to 5 GB to look through. But a word is
/// only wanted if it has at least `shortest` characters. So the next `shortest`
/// bytes are read *from the last one back*: the first that is no letter or
/// digit rules out every word starting before it, and the search goes on
/// after it, the bytes in front of it never read. The Boyer-Moore algorithm
/// skips through a text the same way.
fn words(haystack: &[u8]) -> impl Iterator<Item = &[u8]> {
    let shortest = *ADDRESS_LENGTHS.start();
    let is_gap = |byte: &u8| !WORD_BYTES[usize::from(*byte)];
    // Where a word may start: no letter or digit is right before it.
    let mut start = 0;
    // `from_fn` makes an iterator of a closure: each call gives the next
    // item. `move` gives the closure its own `start`, kept between calls.
    std::iter::from_fn(move || {
        loop {
            // `get` is `None` once fewer than `shortest` bytes are left,
            // and `?` then ends the iterator.
            let window = haystack.get(start..start + shortest)?;
            if let Some(gap) = window.iter().rposition(is_gap) {
                start += gap + 1;
                continue;
            }
            let rest = &haystack[start + shortest..];
            let more = rest.iter().position(is_gap).unwrap_or(rest.len());
            let word = &haystack[start..start + shortest + more];
            start += word.len() + 1;
            if ADDRESS_LENGTHS.contains(&word.len()) {
                return Some(word);
            }
        }
    })
}

/// What `value_table` holds for a byte outside the alphabet.
const NO_VALUE: u8 = u8::MAX;

/// The value of each byte in `alphabet`, its position there, as a table
/// indexed by the byte.
///
/// ## A table built by the compiler
///
/// A `const fn` can run during compilation: called for a `const` item, it
/// leaves only its result, 256 bytes, in the binary. Not everything is
/// allowed there yet: a `for` loop goes through the `Iterator` trait, whose
/// methods aren't `const`, hence the `while`.
const fn value_table(alphabet: &[u8]) -> [u8; 256] {
    let mut table = [NO_VALUE; 256];
    let mut value = 0;
    while value < alphabet.len() {
        table[alphabet[value] as usize] = value as u8;
        value += 1;
    }
    table
}

/// The value of `byte` in the alphabet `table` was made from, if it is there.
fn value_of(byte: u8, table: &[u8; 256]) -> Option<u8> {
    let value = table[usize::from(byte)];
    (value != NO_VALUE).then_some(value)
}

/// Whether `text` has both lower-case and upper-case letters.
fn is_mixed_case(text: &[u8]) -> bool {
    text.iter().any(u8::is_ascii_lowercase) && text.iter().any(u8::is_ascii_uppercase)
}

// ---------------------------------------------------------------------------
// Base58Check: bitcoin, litecoin, dash, tron
// ---------------------------------------------------------------------------

/// Base 58: the digits and letters without `0`, `O`, `I` and `l`, too easy
/// to take for one another on paper.
const BASE58_VALUES: [u8; 256] =
    value_table(b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz");

/// How many characters the 25 bytes of an address can take.
const BASE58CHECK_LENGTHS: RangeInclusive<usize> = 25..=35;

/// The Artifact for `word` if it is a Base58Check address.
///
/// An address is 25 bytes, read as one big number written in base 58: a
/// version byte, which names the currency, the 20-byte hash of a public key
/// or script, and a 4-byte checksum, the start of
/// `SHA-256(SHA-256(version || hash))`.
fn base58check_address(word: &[u8]) -> Option<String> {
    if !BASE58CHECK_LENGTHS.contains(&word.len()) {
        return None;
    }
    let bytes = decode_base58(word)?;
    // The version first: it turns most words away before any hashing.
    let currency = match bytes[0] {
        0x00 | 0x05 => "bitcoin",
        0x30 | 0x32 => "litecoin",
        0x4C | 0x10 => "dash",
        0x41 => "tron",
        _ => return None,
    };
    let (content, checksum) = bytes.split_at(21);
    let digest = Sha256::digest(Sha256::digest(content));
    (digest[..4] == *checksum).then(|| artifact(currency, word))
}

/// Decode base 58 text into an address's 25 bytes, or `None` if a character
/// isn't base 58 or the text stands for another number of bytes.
///
/// 58 is no power of 2, so characters don't map to groups of bits as in
/// base32 (`onion_search`): the text is one number, and each character
/// changes all of it. `bytes` holds that number, most significant byte
/// first; every character multiplies it by 58 and adds its value, byte by
/// byte from the last, with a carry, as on paper.
fn decode_base58(text: &[u8]) -> Option<[u8; 25]> {
    let mut bytes = [0; 25];
    for &character in text {
        let mut carry = u32::from(value_of(character, &BASE58_VALUES)?);
        for byte in bytes.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            // `as u8` keeps the low 8 bits; the rest carries over.
            *byte = carry as u8;
            carry >>= 8;
        }
        // Something left to carry past the first byte: more than 25 bytes.
        if carry != 0 {
            return None;
        }
    }
    // Zeros in front don't change a number, so base 58 writes each leading
    // zero byte as a `1` of its own. As many `1`s as zero bytes, or the text
    // stands for another number of bytes.
    let ones = text.iter().take_while(|&&c| c == b'1').count();
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    (ones == zeros).then_some(bytes)
}

// ---------------------------------------------------------------------------
// Bech32 and Bech32m: bitcoin, litecoin
// ---------------------------------------------------------------------------

/// The 32 characters of Bech32, in the order that makes the characters most
/// often mistaken for one another differ by one bit.
const BECH32_VALUES: [u8; 256] = value_table(b"qpzry9x8gf2tvdw0s3jn54khce6mua7l");

/// The prefixes searched for, and their currencies. `1` separates the
/// prefix from the rest.
const BECH32_PREFIXES: [(&[u8], &str); 2] = [(b"bc1", "bitcoin"), (b"ltc1", "litecoin")];

/// From `bc1`, a version, a 2-byte program (4 characters) and the checksum
/// (6), to `ltc1` and a 40-byte program (64 characters).
const BECH32_LENGTHS: RangeInclusive<usize> = 14..=75;

/// How many characters the checksum takes, at the end.
const BECH32_CHECKSUM_LENGTH: usize = 6;

/// The Artifact for `word`, in lower case, if it is a Bech32 or Bech32m
/// address.
///
/// After its prefix, an address holds a *witness version* (one character),
/// a *witness program* (the hash or key the coins are locked with, 5 bits
/// per character) and a checksum. It may be written in upper case, which
/// makes a smaller QR code, but not in both cases.
fn bech32_address(word: &[u8]) -> Option<String> {
    let (prefix, currency) = BECH32_PREFIXES.into_iter().find(|(prefix, _)| {
        word.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    })?;
    if is_mixed_case(word) {
        return None;
    }
    // `collect` into an `Option<Vec<_>>`: the first `None` (a character
    // that isn't Bech32) ends it and is the result.
    let values: Vec<u8> = word[prefix.len()..]
        .iter()
        .map(|byte| value_of(byte.to_ascii_lowercase(), &BECH32_VALUES))
        .collect::<Option<_>>()?;

    let (&version, rest) = values.split_first()?;
    let program = &rest[..rest.len().checked_sub(BECH32_CHECKSUM_LENGTH)?];
    // Version 0 came with Bech32. Its checksum was then found to miss some
    // added or removed `q`s, so the later versions have the same one with
    // another constant, Bech32m.
    let constant = match version {
        0 => 1,
        1..=16 => 0x2bc8_30a3,
        _ => return None,
    };
    let letters = &prefix[..prefix.len() - 1];
    let valid =
        is_witness_program(version, program) && bech32_checksum(letters, &values) == constant;
    valid.then(|| artifact(currency, &word.to_ascii_lowercase()))
}

/// Whether `program`, 5 bits per value, is one `version` allows: 2 to 40
/// bytes, and for version 0 the 20 of a key's hash or the 32 of a script's.
fn is_witness_program(version: u8, program: &[u8]) -> bool {
    let bits = program.len() * 5;
    // 8 doesn't divide every multiple of 5: the bits after the last whole
    // byte are padding. They must be zeros, and fewer than 5, or the last
    // character would hold padding alone.
    let (bytes, padding) = (bits / 8, bits % 8);
    let padding_is_zero = program
        .last()
        .is_some_and(|last| last & ((1 << padding) - 1) == 0);
    let length_allowed = match version {
        0 => bytes == 20 || bytes == 32,
        _ => (2..=40).contains(&bytes),
    };
    length_allowed && padding < 5 && padding_is_zero
}

/// The checksum of an address, over the `letters` of its prefix and the
/// `values` of all that follows the `1`: Bech32's or Bech32m's constant when
/// the address is right.
///
/// It is the remainder of a division, as in a CRC, but of a polynomial
/// whose coefficients are 5-bit values: up to 4 wrong characters always
/// change it. `GENERATOR` is the divisor, multiplied by 1, 2, 4, 8 and 16.
fn bech32_checksum(letters: &[u8], values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    // The prefix isn't written in the 32 characters: it goes in as the high
    // bits of each letter, a zero, then the low 5 bits of each.
    let high = letters.iter().map(|letter| letter >> 5);
    let low = letters.iter().map(|letter| letter & 31);
    high.chain([0])
        .chain(low)
        .chain(values.iter().copied())
        .fold(1, |remainder: u32, value| {
            // The remainder is 30 bits, six values: the oldest one leaves,
            // the new one comes in, and each bit set in the one leaving
            // brings its multiple of the divisor.
            let leaving = remainder >> 25;
            let shifted = ((remainder & 0x01ff_ffff) << 5) ^ u32::from(value);
            (0..5)
                .filter(|bit| (leaving >> bit) & 1 == 1)
                .fold(shifted, |sum, bit| sum ^ GENERATOR[bit])
        })
}

// ---------------------------------------------------------------------------
// Ethereum
// ---------------------------------------------------------------------------

/// The Artifact for `word`, as written, if it is an ethereum address with
/// its checksum.
///
/// An address is 20 bytes in hex, with no room for a checksum. EIP-55 puts
/// one in the case of the letters, which hex ignores: a letter is a capital
/// when the digit at the same place in the Keccak-256 of the lower-case
/// address is 8 or more. An address all in one case is left out: that is
/// how programs write one without its checksum.
fn ethereum_address(word: &[u8]) -> Option<String> {
    let digits = word.strip_prefix(b"0x")?;
    if digits.len() != 40 || !is_mixed_case(digits) || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    // Keccak-256 as it was submitted to the SHA-3 competition: ethereum
    // chose it before NIST changed the padding, so SHA3-256 gives another
    // hash.
    let hash = Keccak256::digest(digits.to_ascii_lowercase());
    let valid = digits.iter().enumerate().all(|(position, digit)| {
        // Two hex digits per byte, the high half first.
        let byte = hash[position / 2];
        let hash_digit = if position % 2 == 0 {
            byte >> 4
        } else {
            byte & 15
        };
        digit.is_ascii_digit() || digit.is_ascii_uppercase() == (hash_digit >= 8)
    });
    valid.then(|| artifact("ethereum", word))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- Base58Check --

    /// Published addresses, under the currency they belong to: the genesis
    /// block's for bitcoin, the USDT contract for tron, and for the others
    /// the `key_io_valid.json` test data of Bitcoin Core, Litecoin Core and
    /// Dash Core. Both version bytes of each currency that has two.
    const BASE58CHECK: [(&str, &str); 10] = [
        ("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
        ("bitcoin", "1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo"),
        ("bitcoin", "36j4NfKv6Akva9amjWrLG6MuSQym1GuEmm"),
        ("bitcoin", "3BZECeAH8gSKkjrTx8PwMrNQBLG18yHpvf"),
        ("litecoin", "LT2KVaAy1ppRuxRgrS5RNU3vBsy7RibPeA"),
        ("litecoin", "MHrYRxAiMNBTku3eoDHwhA1LQGDjUStZW2"),
        ("dash", "XqZHYpoksmbEPtWstAEki3o8pJ8ZsPfXpK"),
        ("dash", "7XShCrc5u9rZZv7j18WqbUMZMxp8k1Hq4z"),
        ("tron", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"),
        // Each leading `1` is a zero byte: this one, all zeros but its
        // checksum, is among the shortest.
        ("bitcoin", "1111111111111111111114oLvT2"),
    ];

    #[test]
    fn base58check_addresses_are_found_under_their_currency() {
        for (currency, address) in BASE58CHECK {
            for page in [
                address.to_string(),
                format!("Donate to {address}."),
                format!(r#"<a href="{currency}:{address}?amount=1">tip</a>"#),
                format!("<b>{address}</b>"),
            ] {
                assert_eq!(
                    search_addresses(page.as_bytes()),
                    [format!("{currency}:{address}")],
                    "{page}"
                );
            }
        }
    }

    #[test]
    fn one_altered_character_fails_the_base58check_checksum() {
        for (_, address) in BASE58CHECK {
            for position in 0..address.len() {
                let mut altered = address.as_bytes().to_vec();
                altered[position] = if altered[position] == b'z' {
                    b'y'
                } else {
                    b'z'
                };
                assert_eq!(
                    search_addresses(&altered),
                    [""; 0],
                    "{address}, character {position}"
                );
            }
        }
    }

    #[test]
    fn a_base58check_address_glued_to_a_letter_or_digit_is_not_found() {
        for (_, address) in BASE58CHECK {
            // `0`, `O`, `I` and `l` are not base 58, but still letters and
            // digits: the address is part of a longer word.
            // `1` in front adds a zero byte, which changes no other byte.
            for glue in ["a", "Z", "7", "0", "O", "I", "l", "1"] {
                for glued in [format!("{glue}{address}"), format!("{address}{glue}")] {
                    assert_eq!(search_addresses(glued.as_bytes()), [""; 0], "{glued}");
                }
            }
        }
    }

    #[test]
    fn a_base58check_address_missing_a_leading_1_is_not_found() {
        // The number is the same without it, checksum included, but stands
        // for 24 bytes.
        let zeros_first = BASE58CHECK
            .iter()
            .filter_map(|(_, address)| address.strip_prefix('1'));
        for cut in zeros_first {
            assert_eq!(search_addresses(cut.as_bytes()), [""; 0], "{cut}");
        }
    }

    #[test]
    fn a_right_checksum_under_another_version_byte_is_not_found() {
        for other in [
            // Bitcoin's test network (111 and 196), `key_io_valid.json`.
            "mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ",
            "2NC2hEhe28ULKAJkW5MjZ3jtTMJdvXmByvK",
            // Dogecoin (30): the address Dogeparty's coins were burnt at.
            "DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr",
        ] {
            assert_eq!(search_addresses(other.as_bytes()), [""; 0], "{other}");
        }
    }

    #[test]
    fn every_base58check_address_of_a_page_is_found_in_order() {
        let page: String = BASE58CHECK
            .iter()
            .map(|(_, address)| format!("<li>{address}</li> some words between the two\n"))
            .collect();
        let expected: Vec<String> = BASE58CHECK
            .iter()
            .map(|(currency, address)| format!("{currency}:{address}"))
            .collect();
        assert_eq!(search_addresses(page.as_bytes()), expected);
    }

    // -- Bech32 and Bech32m --

    /// The valid `bc1` addresses of BIP-350, then `ltc1` ones from Litecoin
    /// Core's `key_io_valid.json`: witness versions 0, 1, 2 and 16,
    /// programs of 2 to 40 bytes, upper and lower case.
    const BECH32: [(&str, &str); 9] = [
        ("bitcoin", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"),
        (
            "bitcoin",
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
        ),
        ("bitcoin", "BC1SW50QGDZ25J"),
        ("bitcoin", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs"),
        (
            "bitcoin",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        ),
        ("litecoin", "ltc1qhdhvrwe6rgqns8fz28tee0hphr5x7ulw5exv4w"),
        (
            "litecoin",
            "ltc1qa9dykljtgeayhm8ygx25sc22p0wzgudpe4hw9dyvaz0ye3j5kduq9mf68z",
        ),
        (
            "litecoin",
            "ltc1ppu2gv0tujus0f6eggrk7eqmaf0567x6zer4fcuhz4z7ztzq9u9yseqxltc",
        ),
        ("litecoin", "ltc1zjwls6j8c4u"),
    ];

    #[test]
    fn bech32_addresses_are_found_in_lower_case_under_their_currency() {
        for (currency, address) in BECH32 {
            for page in [
                address.to_string(),
                format!("Donate to {address}."),
                format!(r#"<a href="{currency}:{address}?amount=1">tip</a>"#),
                address.to_uppercase(),
                address.to_lowercase(),
            ] {
                assert_eq!(
                    search_addresses(page.as_bytes()),
                    [format!("{currency}:{}", address.to_lowercase())],
                    "{page}"
                );
            }
        }
    }

    #[test]
    fn a_bech32_address_in_mixed_case_is_not_found() {
        for (_, address) in BECH32 {
            // Every letter in turn written in the other case.
            for (position, letter) in address.char_indices() {
                if !letter.is_ascii_alphabetic() {
                    continue;
                }
                let mut mixed = address.as_bytes().to_vec();
                mixed[position] ^= 0x20;
                assert_eq!(
                    search_addresses(&mixed),
                    [""; 0],
                    "{address}, character {position}"
                );
            }
        }
    }

    #[test]
    fn one_altered_character_fails_the_bech32_checksum() {
        for (_, address) in BECH32 {
            let address = address.to_lowercase();
            for position in 0..address.len() {
                let mut altered = address.as_bytes().to_vec();
                altered[position] = if altered[position] == b'q' {
                    b'p'
                } else {
                    b'q'
                };
                assert_eq!(
                    search_addresses(&altered),
                    [""; 0],
                    "{address}, character {position}"
                );
            }
        }
    }

    #[test]
    fn invalid_bech32_addresses_are_not_found() {
        for (invalid, reason) in [
            // The invalid addresses of BIP-173, but those of the test
            // network (`tb1`), which the prefix alone turns away.
            ("tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty", "prefix"),
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", "checksum"),
            ("BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2", "version"),
            ("bc1rw5uspcuh", "program length"),
            (
                "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90",
                "program length",
            ),
            (
                "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
                "program length for version 0",
            ),
            (
                "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",
                "more than 4 bits of padding",
            ),
            ("bc1gmk9yu", "empty data"),
            // Its addresses of version 1 and above, valid before BIP-350
            // gave those versions another constant.
            (
                "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
                "Bech32 for version 1",
            ),
            ("BC1SW50QA3JX3S", "Bech32 for version 16"),
            (
                "bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj",
                "Bech32 for version 2",
            ),
            // The invalid addresses of BIP-350, `tb1` ones left out too.
            (
                "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
                "prefix",
            ),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
                "Bech32 for version 1",
            ),
            (
                "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
                "Bech32 for version 16",
            ),
            (
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
                "Bech32m for version 0",
            ),
            (
                "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
                "character",
            ),
            (
                "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
                "version",
            ),
            ("bc1pw5dgrnzv", "program length"),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
                "program length",
            ),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
                "more than 4 bits of padding",
            ),
            // Bitcoin's test network, valid there.
            (
                "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
                "prefix",
            ),
        ] {
            assert_eq!(
                search_addresses(invalid.as_bytes()),
                [""; 0],
                "{invalid}: {reason}"
            );
        }
    }

    #[test]
    fn a_bech32_address_glued_to_a_letter_or_digit_is_not_found() {
        for (_, address) in BECH32 {
            for glued in [
                format!("a{address}"),
                format!("7{address}"),
                format!("{address}q"),
                format!("{address}Q"),
                format!("{address}1"),
            ] {
                assert_eq!(search_addresses(glued.as_bytes()), [""; 0], "{glued}");
            }
        }
    }

    // -- Ethereum --

    /// The mixed-case test vectors of EIP-55.
    const EIP55: [&str; 4] = [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ];

    #[test]
    fn mixed_case_ethereum_addresses_are_found_as_written() {
        for address in EIP55 {
            for page in [
                address.to_string(),
                format!("Donate to {address}."),
                format!(r#"<a href="ethereum:{address}?value=1">tip</a>"#),
            ] {
                assert_eq!(
                    search_addresses(page.as_bytes()),
                    [format!("ethereum:{address}")],
                    "{page}"
                );
            }
        }
    }

    #[test]
    fn a_letter_in_the_other_case_fails_the_ethereum_checksum() {
        for address in EIP55 {
            for (position, letter) in address.char_indices().skip(2) {
                if !letter.is_ascii_alphabetic() {
                    continue;
                }
                let mut altered = address.as_bytes().to_vec();
                altered[position] ^= 0x20;
                assert_eq!(
                    search_addresses(&altered),
                    [""; 0],
                    "{address}, character {position}"
                );
            }
        }
    }

    #[test]
    fn single_case_ethereum_addresses_are_not_found() {
        for address in [
            // EIP-55's own test vectors: all capitals, then all lower case.
            // They pass its check, but look like the addresses written
            // without one, always in a single case.
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27b1fdb04752bbc536007a920d24acb045561c26",
        ] {
            assert_eq!(search_addresses(address.as_bytes()), [""; 0], "{address}");
        }
        for address in EIP55 {
            let digits = &address[2..];
            for single_case in [digits.to_lowercase(), digits.to_uppercase()] {
                let page = format!("0x{single_case}");
                assert_eq!(search_addresses(page.as_bytes()), [""; 0], "{page}");
            }
        }
    }

    #[test]
    fn an_ethereum_address_inside_a_longer_word_is_not_found() {
        for address in EIP55 {
            for longer in [
                // A 64-digit transaction hash starting with an address.
                format!("{address}{}", "0123456789abcdef01234567"),
                format!("{address}a"),
                format!("{address}g"),
                format!("a{address}"),
                format!("0{address}"),
            ] {
                assert_eq!(search_addresses(longer.as_bytes()), [""; 0], "{longer}");
            }
            // Without its `0x`, 40 hex digits are any SHA-1.
            assert_eq!(search_addresses(&address.as_bytes()[2..]), [""; 0]);
        }
    }
}
