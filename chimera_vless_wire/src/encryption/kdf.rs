//! Xray uses Go strings as binary BLAKE3 contexts. The public Rust
//! derive_key takes UTF-8, so use the crate's compression implementation
//! for the context pass only. The key-material pass is a normal Hasher.
use blake3::{
    Hasher,
    hazmat::{HasherExt, left_subtree_len},
    platform::{Platform, le_bytes_from_words_32},
};

pub(super) fn derive(context: &[u8], material: &[u8]) -> [u8; 32] {
    let key = context_hash(Platform::detect(), context, 0, true);
    let mut hasher = Hasher::new_from_context_key(&key);
    *hasher.update(material).finalize().as_bytes()
}

// BLAKE3 specification, sections 2.3 and 2.5. The compression function,
// flags and tree shape are identical for binary and textual contexts.
const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C,
    0x1F83D9AB, 0x5BE0CD19,
];
const CHUNK_START: u8 = 1;
const CHUNK_END: u8 = 2;
const PARENT: u8 = 4;
const ROOT: u8 = 8;
const DERIVE_KEY_CONTEXT: u8 = 32;

fn context_hash(
    platform: Platform,
    input: &[u8],
    counter: u64,
    root: bool,
) -> [u8; 32] {
    let mut cv = IV;
    let flags = DERIVE_KEY_CONTEXT | if root { ROOT } else { 0 };
    let mut block = [0; blake3::BLOCK_LEN];
    if input.len() > blake3::CHUNK_LEN {
        let left = left_subtree_len(input.len() as u64) as usize;
        let (a, b) = input.split_at(left);
        block[..32].copy_from_slice(&context_hash(platform, a, counter, false));
        block[32..].copy_from_slice(&context_hash(
            platform,
            b,
            counter + (left / blake3::CHUNK_LEN) as u64,
            false,
        ));
        platform.compress_in_place(&mut cv, &block, 64, 0, flags | PARENT);
    } else {
        let mut tail = input;
        let mut first = CHUNK_START;
        while tail.len() > block.len() {
            let (head, rest) = tail.split_at(block.len());
            block.copy_from_slice(head);
            platform.compress_in_place(
                &mut cv,
                &block,
                64,
                counter,
                DERIVE_KEY_CONTEXT | first,
            );
            first = 0;
            tail = rest;
        }
        block.fill(0);
        block[..tail.len()].copy_from_slice(tail);
        platform.compress_in_place(
            &mut cv,
            &block,
            tail.len() as u8,
            counter,
            flags | first | CHUNK_END,
        );
    }
    le_bytes_from_words_32(&cv)
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_context_adapter_matches_the_standard_library_mode() {
        for length in [
            0, 1, 16, 32, 63, 64, 65, 1023, 1024, 1025, 1120, 1216, 2048, 3073,
            16645,
        ] {
            let context = "A".repeat(length);
            assert_eq!(
                super::derive(context.as_bytes(), b"material"),
                blake3::derive_key(&context, b"material"),
                "length {length}"
            );
        }
    }
}
