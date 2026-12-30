//! Leighton-Micali signatures (RFC 8554) with LMOTS_SHA256_N32_W8, for a CA that keeps its leaf
//! index in a one-way counter: the key is a seed and an identifier, and the caller passes the
//! index of each signature.
//!
//! Private keys are derived from the seed as in RFC 8554, Appendix A.

use digest::Digest;

use crate::Result;

const N: usize = 32;
/// The number of W8 hash chains: 32 message digits and 2 checksum digits.
const P: usize = 34;
const CHAIN_LENGTH: u8 = 255;
const LMOTS_SHA256_N32_W8: u32 = 4;

const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];

pub type Identifier = [u8; 16];
pub type Seed = [u8; N];
type Node = [u8; N];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Height {
    H5,
    H10,
    H15,
    H20,
    H25,
}

impl Height {
    pub fn levels(self) -> u32 {
        match self {
            Height::H5 => 5,
            Height::H10 => 10,
            Height::H15 => 15,
            Height::H20 => 20,
            Height::H25 => 25,
        }
    }

    /// The LM_SHA256_M32_H* typecode.
    fn typecode(self) -> u32 {
        4 + self.levels() / 5
    }

    fn from_typecode(typecode: u32) -> Option<Self> {
        [Height::H5, Height::H10, Height::H15, Height::H20, Height::H25]
            .into_iter()
            .find(|height| height.typecode() == typecode)
    }

    pub fn leaves(self) -> u32 {
        1 << self.levels()
    }
}

/// The size of an LMS public key.
pub const PUBLIC_KEY_LENGTH: usize = 4 + 4 + 16 + N;

/// The LMS public key of a tree with identifier `id` and root hash `root`: u32str(type) ||
/// u32str(otstype) || I || T[1].
pub fn public_key(height: Height, id: &Identifier, root: &[u8; N]) -> [u8; PUBLIC_KEY_LENGTH] {
    let mut public_key = [0; PUBLIC_KEY_LENGTH];
    public_key[..4].copy_from_slice(&height.typecode().to_be_bytes());
    public_key[4..8].copy_from_slice(&LMOTS_SHA256_N32_W8.to_be_bytes());
    public_key[8..24].copy_from_slice(id);
    public_key[24..].copy_from_slice(root);
    public_key
}

/// The size of an LMS signature of a tree of `height`.
pub const fn signature_length(height: u32) -> usize {
    4 + (4 + N + P * N) + 4 + height as usize * N
}

fn hash<D: Digest>(parts: &[&[u8]]) -> Node {
    let mut hasher = D::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().as_slice().try_into().expect("the hash is 32 bytes")
}

/// Runs the hash chain `chain` of leaf `q` from step `from` to step `to`.
fn chain<D: Digest>(id: &Identifier, q: u32, chain: u16, mut value: Node, from: u8, to: u8) -> Node {
    for step in from..to {
        value = hash::<D>(&[id, &q.to_be_bytes(), &chain.to_be_bytes(), &[step], &value]);
    }
    value
}

/// A hash chain of an OTS key, run from step `from` to step `to`, leaving its end in `value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain {
    pub index: u16,
    pub value: [u8; N],
    pub from: u8,
    pub to: u8,
}

/// Runs each of `chains` of leaf `q` with `D`, one step at a time.
pub fn run_chains<D: Digest>(id: &Identifier, q: u32, chains: &mut [Chain]) {
    for c in chains {
        c.value = chain::<D>(id, q, c.index, c.value, c.from, c.to);
    }
}

/// SHA-256 for LMS, which may run the hash chains of a leaf, nearly all of LMS's work, its own way.
pub trait LmsHash: Digest + Sized {
    /// Runs each of `chains` of leaf `q`.
    fn run_chains(id: &Identifier, q: u32, chains: &mut [Chain]) {
        run_chains::<Self>(id, q, chains)
    }
}

impl LmsHash for sha2::Sha256 {}

/// The 34 digits that the hash chains of an OTS signature of `digest` end at, with the checksum.
fn digits(digest: &Node) -> [u8; P] {
    let mut digits = [0; P];
    digits[..N].copy_from_slice(digest);
    let checksum: u16 = digest.iter().map(|&digit| u16::from(CHAIN_LENGTH - digit)).sum();
    digits[N..].copy_from_slice(&checksum.to_be_bytes());
    digits
}

fn message_digest<D: Digest>(id: &Identifier, q: u32, randomizer: &[u8], message: &[u8]) -> Node {
    hash::<D>(&[id, &q.to_be_bytes(), &D_MESG, randomizer, message])
}

fn leaf<D: Digest>(id: &Identifier, leaves: u32, q: u32, ots_public_key: &Node) -> Node {
    hash::<D>(&[id, &(leaves + q).to_be_bytes(), &D_LEAF, ots_public_key])
}

fn interior<D: Digest>(id: &Identifier, r: u32, left: &Node, right: &Node) -> Node {
    hash::<D>(&[id, &r.to_be_bytes(), &D_INTR, left, right])
}

/// An LMS private key with the whole tree, so that signing costs one OTS signature.
pub struct SigningKey<D> {
    height: Height,
    id: Identifier,
    seed: Seed,
    /// The nodes of the tree, with the root at 1 and the leaves from `height.leaves()` on.
    tree: Vec<Node>,
    hash: core::marker::PhantomData<D>,
}

impl<D: LmsHash> SigningKey<D> {
    /// Computes the tree of `height` from the seed, which takes about 8,700 hashes per leaf.
    pub fn new(height: Height, id: Identifier, seed: Seed) -> Self {
        let leaves = height.leaves();
        let mut tree = vec![[0; N]; 2 * leaves as usize];
        for q in 0..leaves {
            let mut ots = D::new();
            ots.update(id);
            ots.update(q.to_be_bytes());
            ots.update(D_PBLC);
            let mut chains = Self::private_chains(&id, &seed, q, |_| CHAIN_LENGTH);
            D::run_chains(&id, q, &mut chains);
            for chain in &chains {
                ots.update(chain.value);
            }
            let ots_public_key: Node = ots.finalize().as_slice().try_into().expect("the hash is 32 bytes");
            tree[(leaves + q) as usize] = leaf::<D>(&id, leaves, q, &ots_public_key);
        }
        for r in (1..leaves).rev() {
            let (left, right) = (tree[2 * r as usize], tree[2 * r as usize + 1]);
            tree[r as usize] = interior::<D>(&id, r, &left, &right);
        }
        SigningKey { height, id, seed, tree, hash: core::marker::PhantomData }
    }

    fn private(id: &Identifier, seed: &Seed, q: u32, i: u16) -> Node {
        hash::<D>(&[id, &q.to_be_bytes(), &i.to_be_bytes(), &[0xff], seed])
    }

    /// The chains of leaf `q` that start at its private keys, each run to step `to(i)`.
    fn private_chains(id: &Identifier, seed: &Seed, q: u32, to: impl Fn(usize) -> u8) -> [Chain; P] {
        core::array::from_fn(|i| Chain { index: i as u16, value: Self::private(id, seed, q, i as u16), from: 0, to: to(i) })
    }

    pub fn height(&self) -> Height {
        self.height
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        public_key(self.height, &self.id, &self.tree[1])
    }

    /// Signs `message` with leaf `q`, which must never sign anything else, and the random
    /// `randomizer`.
    pub fn sign(&self, q: u32, randomizer: &[u8; N], message: &[u8]) -> Result<Vec<u8>> {
        let leaves = self.height.leaves();
        if q >= leaves {
            return Err("the LMS tree has no leaves left".into());
        }
        let digest = message_digest::<D>(&self.id, q, randomizer, message);
        let mut signature = Vec::with_capacity(signature_length(self.height.levels()));
        signature.extend_from_slice(&q.to_be_bytes());
        signature.extend_from_slice(&LMOTS_SHA256_N32_W8.to_be_bytes());
        signature.extend_from_slice(randomizer);
        let digits = digits(&digest);
        let mut chains = Self::private_chains(&self.id, &self.seed, q, |i| digits[i]);
        D::run_chains(&self.id, q, &mut chains);
        for chain in &chains {
            signature.extend_from_slice(&chain.value);
        }
        signature.extend_from_slice(&self.height.typecode().to_be_bytes());
        let mut r = leaves + q;
        while r > 1 {
            signature.extend_from_slice(&self.tree[(r ^ 1) as usize]);
            r /= 2;
        }
        Ok(signature)
    }
}

/// Verifies an LMS signature with LMOTS_SHA256_N32_W8 (RFC 8554, algorithm 6).
pub fn verify<D: LmsHash>(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let bad_key = || "not an LMS public key with LMOTS_SHA256_N32_W8";
    if public_key.len() != PUBLIC_KEY_LENGTH || public_key[4..8] != LMOTS_SHA256_N32_W8.to_be_bytes() {
        return Err(bad_key().into());
    }
    let height = Height::from_typecode(u32::from_be_bytes(public_key[..4].try_into()?)).ok_or_else(bad_key)?;
    let id: Identifier = public_key[8..24].try_into()?;
    if signature.len() != signature_length(height.levels())
        || signature[4..8] != LMOTS_SHA256_N32_W8.to_be_bytes()
        || signature[8 + N + P * N..12 + N + P * N] != height.typecode().to_be_bytes()
    {
        return Err("the LMS signature does not match the public key's parameters".into());
    }
    let q = u32::from_be_bytes(signature[..4].try_into()?);
    let leaves = height.leaves();
    if q >= leaves {
        return Err("the LMS signature has an invalid leaf index".into());
    }
    let randomizer = &signature[8..8 + N];
    let chains = signature[8 + N..8 + N + P * N].chunks_exact(N);
    let mut path = signature[12 + N + P * N..].chunks_exact(N);

    let digest = message_digest::<D>(&id, q, randomizer, message);
    let mut ots = D::new();
    ots.update(id);
    ots.update(q.to_be_bytes());
    ots.update(D_PBLC);
    let digits = digits(&digest);
    let mut ends = [Chain { index: 0, value: [0; N], from: 0, to: CHAIN_LENGTH }; P];
    for (i, (end, value)) in ends.iter_mut().zip(chains).enumerate() {
        *end = Chain { index: i as u16, value: value.try_into()?, from: digits[i], to: CHAIN_LENGTH };
    }
    D::run_chains(&id, q, &mut ends);
    for end in &ends {
        ots.update(end.value);
    }
    let ots_public_key: Node = ots.finalize().as_slice().try_into()?;

    let mut r = leaves + q;
    let mut node = leaf::<D>(&id, leaves, q, &ots_public_key);
    while r > 1 {
        let sibling: Node = path.next().ok_or("the LMS path is short")?.try_into()?;
        node = if r % 2 == 0 {
            interior::<D>(&id, r / 2, &node, &sibling)
        } else {
            interior::<D>(&id, r / 2, &sibling, &node)
        };
        r /= 2;
    }
    if node[..] == public_key[24..] { Ok(()) } else { Err("invalid LMS signature".into()) }
}

#[cfg(test)]
mod tests {
    use sha2::Sha256;

    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// The second level of RFC 8554, Appendix F, test case 2.
    fn rfc8554_test_case_2() -> (SigningKey<Sha256>, Vec<u8>) {
        let id = hex("215f83b7ccb9acbcd08db97b0d04dc2b").try_into().unwrap();
        let seed = hex("a1c4696e2608035a886100d05cd99945eb3370731884a8235e2fb3d4d71f2547").try_into().unwrap();
        (SigningKey::new(Height::H5, id, seed), hex(include_str!("../tests/rfc8554-test-case-2-signature.hex")))
    }

    const RFC8554_MESSAGE: &[u8] = b"The enumeration in the Constitution, of certain rights, shall not be construed to deny or disparage others retained by the people.\n";

    #[test]
    fn computes_the_rfc8554_public_key() {
        let (key, _) = rfc8554_test_case_2();
        let public_key = key.public_key();
        assert_eq!(public_key[..8], hex("00000005 00000004")[..]);
        assert_eq!(public_key[24..], hex("a1cd035833e0e90059603f26e07ad2aad152338e7a5e5984bcd5f7bb4eba40b7")[..]);
    }

    #[test]
    fn makes_the_rfc8554_signature() {
        let (key, expected) = rfc8554_test_case_2();
        let randomizer = expected[8..40].try_into().unwrap();
        assert_eq!(key.sign(4, &randomizer, RFC8554_MESSAGE).unwrap(), expected);
        verify::<Sha256>(&key.public_key(), RFC8554_MESSAGE, &expected).unwrap();
    }

    #[test]
    fn rejects_what_was_not_signed() {
        let (key, signature) = rfc8554_test_case_2();
        let public_key = key.public_key();
        assert!(verify::<Sha256>(&public_key, b"another message", &signature).is_err());
        for position in [0, 3, 8, 40, 8 + N + P * N + 4, signature.len() - 1] {
            let mut tampered = signature.clone();
            tampered[position] ^= 1;
            assert!(verify::<Sha256>(&public_key, RFC8554_MESSAGE, &tampered).is_err(), "byte {position}");
        }
        assert!(key.sign(32, &[0; N], RFC8554_MESSAGE).is_err());
    }

    #[test]
    fn signs_with_every_leaf() {
        let key = SigningKey::<Sha256>::new(Height::H5, [7; 16], [9; N]);
        for q in 0..Height::H5.leaves() {
            let signature = key.sign(q, &[q as u8; N], b"message").unwrap();
            assert_eq!(signature.len(), signature_length(5));
            verify::<Sha256>(&key.public_key(), b"message", &signature).unwrap();
        }
    }
}
