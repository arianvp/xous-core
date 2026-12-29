//! SHA-256 on the combohash engine of the bao1x SCE, for the LMS trees of the attestation CA.
//!
//! Nearly every LMS hash is a message of at most 55 bytes, one block with its padding, which the
//! engine hashes from its initial state. Longer messages are hashed in software, and so is
//! everything if the engine could not be mapped or does not agree with software when [`report`]
//! first checks it.

use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use bao1x_api::sce::combohash::*;
use digest::typenum::U32;
use digest::{Digest, FixedOutput, HashMarker, Output, OutputSizeUser, Update};
use fido_attestation::lms::{self, Chain, Identifier, LmsHash};
use utralib::{utra, CSR};

const BLOCK_LENGTH: usize = 64;
/// The longest message that fits one block with its padding.
const ONE_BLOCK: usize = BLOCK_LENGTH - 9;
/// The SCE's RAM, which the engine loads its constants from (see boot0's `init_hash`).
const SCE_RAM_LENGTH: usize = 10 * 1024;
const SCE_RAM_PAGES: usize = SCE_RAM_LENGTH.div_ceil(4096) * 4096;
/// The words of a message block, and of a digest, in the engine's message and output segments.
const SLOT_WORDS: usize = BLOCK_LENGTH / 4;
const DIGEST_WORDS: usize = 8;

struct Engine {
    csr: CSR<u32>,
    sce_ram: *mut u32,
}

// Safety: the engine is only reached through the mutex below.
unsafe impl Send for Engine {}

static ENGINE: Mutex<Option<Engine>> = Mutex::new(None);

impl Engine {
    fn map() -> Result<Engine, xous::Error> {
        let flags = xous::MemoryFlags::R | xous::MemoryFlags::W;
        let csr = xous::syscall::map_memory(
            xous::MemoryAddress::new(utra::combohash::HW_COMBOHASH_BASE),
            None,
            4096,
            flags,
        )?;
        let sce_ram = xous::syscall::map_memory(
            xous::MemoryAddress::new(utralib::HW_SEG_LKEY_MEM),
            None,
            SCE_RAM_PAGES,
            flags,
        )?;
        Ok(Engine { csr: CSR::new(csr.as_mut_ptr() as *mut u32), sce_ram: sce_ram.as_mut_ptr() as *mut u32 })
    }

    /// The word at `address` in the SCE's RAM.
    fn word(&self, address: usize) -> *mut u32 {
        let offset = address - utralib::HW_SEG_LKEY_MEM;
        assert!(offset < SCE_RAM_LENGTH && offset % 4 == 0);
        // Safety: the offset is within the mapped SCE RAM.
        unsafe { self.sce_ram.add(offset / 4) }
    }

    fn run(&mut self, function: HashFunction, swap: u32) {
        let csr = &mut self.csr;
        csr.wo(utra::combohash::SFR_OPT3, swap);
        csr.wfo(utra::combohash::SFR_CRFUNC_CR_FUNC, function as u32);
        csr.wo(utra::combohash::SFR_FR, 0xf);
        csr.wo(utra::combohash::SFR_AR, 0x5a);
        while csr.rf(utra::combohash::SFR_FR_MFSM_DONE) == 0 {}
        csr.rmwf(utra::combohash::SFR_FR_MFSM_DONE, 1);
    }

    /// Hashes a message of at most [`ONE_BLOCK`] bytes.
    fn hash(&mut self, message: &[u8]) -> [u8; 32] {
        assert!(message.len() <= ONE_BLOCK);
        let mut block = [0u8; BLOCK_LENGTH];
        block[..message.len()].copy_from_slice(message);
        block[message.len()] = 0x80;
        block[BLOCK_LENGTH - 8..].copy_from_slice(&(message.len() as u64 * 8).to_be_bytes());
        for (i, word) in block.chunks_exact(4).enumerate() {
            let word = u32::from_ne_bytes(word.try_into().expect("4 bytes"));
            // Safety: the message segment holds 512 bytes.
            unsafe { self.word(utralib::HW_SEG_MSG_MEM + 4 * i).write_volatile(word) };
        }
        self.csr.wfo(utra::combohash::SFR_OPT2_CR_OPT_IFSTART, 1);
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_MSG, 0);
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_HOUT2, 0);
        self.csr.wo(utra::combohash::SFR_OPT1, 0);
        let swap = Opt3SwapEndian::default().with_seg_hout(true).with_seg_msg(true).with_seg_result(true);
        self.run(HashFunction::Sha256, swap.raw_value());
        self.csr.wfo(utra::combohash::SFR_OPT2_CR_OPT_IFSTART, 0);
        let mut digest = [0u8; 32];
        for (i, chunk) in digest.chunks_exact_mut(4).enumerate() {
            // Safety: the output segment holds 256 bytes.
            let word = unsafe { self.word(utralib::HW_SEG_HOUT_MEM + 4 * i).read_volatile() };
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        digest
    }

    /// Points the engine at message and output slot `slot` and starts it. The engine ignores writes
    /// to its registers while it is busy, so this must only be called while it is idle.
    /// The engine writes its digest at the HOUT2 pointer and swaps it as `seg_result` says; the HOUT
    /// pointer is where it would load a state to continue from.
    fn start_slot(&mut self, slot: usize) {
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_MSG, (slot * SLOT_WORDS) as u32);
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_HOUT2, (slot * DIGEST_WORDS) as u32);
        self.csr.wo(utra::combohash::SFR_AR, 0x5a);
    }

    fn wait(&mut self) {
        while self.csr.rf(utra::combohash::SFR_FR_MFSM_DONE) == 0 {}
        self.csr.wo(utra::combohash::SFR_FR, self.csr.ms(utra::combohash::SFR_FR_MFSM_DONE, 1));
    }

    fn message_word(&self, slot: usize, word: usize) -> *mut u32 {
        self.word(utralib::HW_SEG_MSG_MEM + 4 * (slot * SLOT_WORDS + word))
    }

    /// Writes the words of the message of a chain step that change from step to step, words 5 to
    /// 13 of `I ‖ q ‖ i ‖ j ‖ tmp` and its padding, with `tmp` as the engine's output words.
    fn write_step(&mut self, slot: usize, index: u16, step: u8, value: &[u32; DIGEST_WORDS]) {
        let [i0, i1] = index.to_be_bytes();
        let mut words = [0u32; 9];
        words[0] = u32::from(i0) | u32::from(i1) << 8 | u32::from(step) << 16 | value[0] << 24;
        for k in 0..7 {
            words[1 + k] = value[k] >> 8 | value[k + 1] << 24;
        }
        words[8] = value[7] >> 8 | 0x80 << 24;
        for (k, &word) in words.iter().enumerate() {
            // Safety: within the message segment.
            unsafe { self.message_word(slot, 5 + k).write_volatile(word) };
        }
    }

    fn read_digest(&self, slot: usize) -> [u32; DIGEST_WORDS] {
        core::array::from_fn(|k| {
            // Safety: within the output segment.
            unsafe { self.word(utralib::HW_SEG_HOUT_MEM + 4 * (slot * DIGEST_WORDS + k)).read_volatile() }
        })
    }

    /// Runs `chains` of leaf `q` with two chains in flight: while the engine hashes a step of one,
    /// the CPU reads the other's last step and writes its next.
    fn run_chains(&mut self, id: &Identifier, q: u32, chains: &mut [Chain]) {
        let mut prefix = [0u8; 20];
        prefix[..16].copy_from_slice(id);
        prefix[16..].copy_from_slice(&q.to_be_bytes());
        let length_word = u32::from_le_bytes([0, 0, 0x01, 0xb8]);
        for slot in 0..2 {
            for (k, word) in prefix.chunks_exact(4).enumerate() {
                let word = u32::from_le_bytes(word.try_into().expect("4 bytes"));
                // Safety: within the message segment.
                unsafe { self.message_word(slot, k).write_volatile(word) };
            }
            // Safety: within the message segment.
            unsafe {
                self.message_word(slot, 14).write_volatile(0);
                self.message_word(slot, 15).write_volatile(length_word);
            }
        }
        self.csr.wfo(utra::combohash::SFR_OPT2_CR_OPT_IFSTART, 1);
        self.csr.wo(utra::combohash::SFR_OPT1, 0);
        let swap = Opt3SwapEndian::default().with_seg_hout(true).with_seg_msg(true).with_seg_result(true);
        self.csr.wo(utra::combohash::SFR_OPT3, swap.raw_value());
        self.csr.wfo(utra::combohash::SFR_CRFUNC_CR_FUNC, HashFunction::Sha256 as u32);
        self.csr.wo(utra::combohash::SFR_FR, 0xf);

        struct Lane {
            chain: usize,
            step: u8,
            value: [u32; DIGEST_WORDS],
        }
        let mut next = 0;
        let mut take = |chains: &mut [Chain], engine: &mut Engine, slot: usize| -> Option<Lane> {
            while next < chains.len() {
                let c = &chains[next];
                next += 1;
                if c.from < c.to {
                    let value = core::array::from_fn(|k| {
                        u32::from_le_bytes(c.value[4 * k..4 * k + 4].try_into().expect("4 bytes"))
                    });
                    engine.write_step(slot, c.index, c.from, &value);
                    return Some(Lane { chain: next - 1, step: c.from, value });
                }
            }
            None
        };
        let mut lanes = [take(chains, self, 0), take(chains, self, 1)];
        let mut running = None;
        if lanes[0].is_some() {
            self.start_slot(0);
            running = Some(0);
        }
        while let Some(slot) = running {
            self.wait();
            let other = 1 - slot;
            running = None;
            if lanes[other].is_some() {
                self.start_slot(other);
                running = Some(other);
            }
            let digest = self.read_digest(slot);
            let lane = lanes[slot].as_mut().expect("the slot that ran has a chain");
            lane.value = digest;
            lane.step += 1;
            let c = &chains[lane.chain];
            if lane.step < c.to {
                let (index, step) = (c.index, lane.step);
                self.write_step(slot, index, step, &digest);
            } else {
                let lane = lanes[slot].take().expect("the slot that ran has a chain");
                for (k, word) in lane.value.iter().enumerate() {
                    chains[lane.chain].value[4 * k..4 * k + 4].copy_from_slice(&word.to_le_bytes());
                }
                lanes[slot] = take(chains, self, slot);
            }
            if running.is_none() && lanes[slot].is_some() {
                self.start_slot(slot);
                running = Some(slot);
            }
        }
        self.csr.wfo(utra::combohash::SFR_OPT2_CR_OPT_IFSTART, 0);
    }

    /// Loads the round constants of all hash functions into the engine, as boot0 does.
    fn load_constants(&mut self) {
        #[rustfmt::skip]
        let constants = SHA256_H.iter()
            .chain(SHA256_K.iter())
            .chain(SHA512_H.iter())
            .chain(SHA512_K.iter())
            .chain(BLK2S_H.iter())
            .chain(BLK2B_H.iter())
            .chain(BLK2_X.iter())
            .chain(BLK3_H.iter())
            .chain(BLK3_X.iter())
            .chain(RIPMD_H.iter())
            .chain(RIPMD_K.iter())
            .chain(RIPMD_X.iter())
            .chain(RAMSEG_SHA3.iter());
        for (i, &constant) in constants.take(SCE_RAM_LENGTH / 4).enumerate() {
            // Safety: within the mapped SCE RAM.
            unsafe { self.sce_ram.add(i).write_volatile(constant) };
        }
        self.run(HashFunction::Init, 0);
    }

    /// Whether the engine hashes messages of every length it takes as software does.
    fn agrees(&mut self) -> bool {
        let mut message = [0u8; ONE_BLOCK];
        for (i, byte) in message.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        (0..=ONE_BLOCK).all(|length| {
            let message = &message[..length];
            self.hash(message)[..] == sha2::Sha256::digest(message)[..]
        })
    }
}

static REPORT: OnceLock<String> = OnceLock::new();

/// Maps the engine and checks it against software the first time it is called, and returns what it
/// found. If the engine could not be mapped or disagrees with software, [`Sha256`] hashes in
/// software.
pub fn report() -> &'static str {
    REPORT.get_or_init(|| {
        let report = check();
        log::info!("{report}");
        report
    })
}

const TIMED_HASHES: u32 = 20_000;

/// Hashes 55 bytes [`TIMED_HASHES`] times, each time over the previous digest, and returns the last
/// digest and the rate per second.
fn timed(mut hash: impl FnMut(&[u8]) -> [u8; 32]) -> ([u8; 32], u64) {
    let mut value = [0u8; 32];
    let start = Instant::now();
    for _ in 0..TIMED_HASHES {
        value = hash(&[&value[..], &[0; ONE_BLOCK - 32]].concat());
    }
    (value, (TIMED_HASHES as f64 / start.elapsed().as_secs_f64()) as u64)
}

/// Chains of leaf 5 to test the engine's chains with: a leaf's 34 full chains, then chains of
/// every kind of range, in sets of one, two and three.
fn test_chains() -> Vec<Vec<Chain>> {
    let start = |i: u16| core::array::from_fn(|k| (k as u8).wrapping_mul(29) ^ i as u8);
    let leaf = (0..34).map(|i| Chain { index: i, value: start(i), from: 0, to: 255 }).collect();
    let ranges = [(0, 0), (3, 200), (254, 255), (0, 1), (17, 17), (100, 255), (255, 255), (0, 2)];
    let mixed: Vec<Chain> = ranges
        .iter()
        .enumerate()
        .map(|(i, &(from, to))| Chain { index: 300 + i as u16, value: start(i as u16), from, to })
        .collect();
    let mut sets = vec![leaf];
    for size in 1..=3 {
        sets.extend(mixed.chunks(size).map(<[Chain]>::to_vec));
    }
    sets
}

/// Whether the engine runs [`test_chains`] as software does, and the rate of its hashes over the
/// chains of a leaf.
fn chains_agree(engine: &mut Engine) -> (bool, u64) {
    let id = *b"dabao-fido chain";
    let mut rate = 0;
    let agree = test_chains().into_iter().enumerate().all(|(n, mut chains)| {
        let mut expected = chains.clone();
        lms::run_chains::<sha2::Sha256>(&id, 5, &mut expected);
        let start = Instant::now();
        engine.run_chains(&id, 5, &mut chains);
        if n == 0 {
            let steps: u32 = chains.iter().map(|c| u32::from(c.to - c.from)).sum();
            rate = (steps as f64 / start.elapsed().as_secs_f64()) as u64;
        }
        chains == expected
    });
    (agree, rate)
}

fn check() -> String {
    let (software_value, software_rate) = timed(|message| sha2::Sha256::digest(message).into());
    let software = format!("SHA-256 of 55 bytes: {software_rate} per second in software");
    let mut engine = match Engine::map() {
        Ok(engine) => engine,
        Err(e) => return format!("{software}; couldn't map the hash engine ({e:?}), so the CA hashes in software"),
    };
    let mut loaded = "";
    if !engine.agrees() {
        engine.load_constants();
        loaded = " after loading its constants";
        if !engine.agrees() {
            return format!("{software}; the hash engine disagrees with it, so the CA hashes in software");
        }
    }
    let (engine_value, engine_rate) = timed(|message| engine.hash(message));
    let (chains_agree, chain_rate) = chains_agree(&mut engine);
    let both = format!(
        "{software}, {engine_rate} on the hash engine{loaded}, and {chain_rate} on the engine in two slots over the chains of a leaf"
    );
    if engine_value != software_value {
        return format!("{both}; they disagree, so the CA hashes in software");
    }
    if !chains_agree {
        return format!("{both}; the engine's chains disagree with software, so the CA hashes in software");
    }
    *ENGINE.lock().unwrap() = Some(engine);
    if !hashes_as_software() {
        *ENGINE.lock().unwrap() = None;
        return format!("{both}; hashing in parts disagrees with software, so the CA hashes in software");
    }
    format!("{both}; the CA hashes on the engine")
}

/// Whether [`Sha256`] hashes messages of up to three blocks, given in up to three parts, as software does.
fn hashes_as_software() -> bool {
    let message: Vec<u8> = (0..3 * BLOCK_LENGTH as u32).map(|i| (i * 101 % 251) as u8).collect();
    (0..=message.len()).step_by(7).chain([ONE_BLOCK, ONE_BLOCK + 1]).all(|length| {
        let message = &message[..length];
        let expected = sha2::Sha256::digest(message);
        [length / 3, length / 2, ONE_BLOCK.min(length)].iter().all(|&first| {
            let (a, rest) = message.split_at(first);
            let (b, c) = rest.split_at(rest.len() / 2);
            let mut hasher = Sha256::default();
            Update::update(&mut hasher, a);
            Update::update(&mut hasher, b);
            Update::update(&mut hasher, c);
            hasher.finalize_fixed() == expected
        })
    })
}

/// SHA-256 that hashes one-block messages on the engine once [`start`] found it working.
#[derive(Clone)]
pub struct Sha256 {
    buffer: [u8; ONE_BLOCK],
    length: usize,
    software: Option<sha2::Sha256>,
}

impl Default for Sha256 {
    fn default() -> Self {
        Sha256 { buffer: [0; ONE_BLOCK], length: 0, software: None }
    }
}

impl HashMarker for Sha256 {}

impl OutputSizeUser for Sha256 {
    type OutputSize = U32;
}

impl Update for Sha256 {
    fn update(&mut self, data: &[u8]) {
        if let Some(software) = &mut self.software {
            Update::update(software, data);
        } else if self.length + data.len() <= ONE_BLOCK {
            self.buffer[self.length..self.length + data.len()].copy_from_slice(data);
            self.length += data.len();
        } else {
            let mut software = sha2::Sha256::default();
            Update::update(&mut software, &self.buffer[..self.length]);
            Update::update(&mut software, data);
            self.software = Some(software);
        }
    }
}

impl LmsHash for Sha256 {
    fn run_chains(id: &Identifier, q: u32, chains: &mut [Chain]) {
        match ENGINE.lock().unwrap().as_mut() {
            Some(engine) => engine.run_chains(id, q, chains),
            None => lms::run_chains::<sha2::Sha256>(id, q, chains),
        }
    }
}

impl FixedOutput for Sha256 {
    fn finalize_into(self, out: &mut Output<Self>) {
        let digest: [u8; 32] = match self.software {
            Some(software) => software.finalize_fixed().into(),
            None => {
                let message = &self.buffer[..self.length];
                match ENGINE.lock().unwrap().as_mut() {
                    Some(engine) => engine.hash(message),
                    None => sha2::Sha256::digest(message).into(),
                }
            }
        };
        out.copy_from_slice(&digest);
    }
}
