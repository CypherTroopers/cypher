//! STARK QC worker linked into the Cypherium executable.
use bench::{Counting, Jemalloc};
use leanvm::aggregate::{Leaf, LeafShape, Tree, TreeProof, TreeShape};
use leanvm::{Output, PerTable, Program, Proof, Prover, Rate, TableId};
use leanvm_guest::PublicValues;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::num::NonZeroUsize;
use std::panic;
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: Counting<Jemalloc> = Counting(Jemalloc);

const ELF: &[u8] = include_bytes!(env!("CPH_STARK_QC_GUEST_ELF"));
const ELF_SHA256: &str = "c64758376022091093ac5f23ab768f6bbcfcf535d09490c3dac46111686d4847";
const PROFILE: &str = "cph-stark-qc-mldsa44-object-trial-v1";
const KEY_BYTES: usize = 1312;
const SIG_BYTES: usize = 2420;
const MAX_SIGNERS: usize = 54;
const MAX_PROOF: usize = 512 * 1024 - 36;
const ROWS: [usize; TableId::ALL.len()] = [
    1048576, 131072, 131072, 65536, 65536, 262144, 65536, 16, 16, 32, 8,
];
const LEAF_DOMAIN: [u64; 4] = [
    u64::from_le_bytes(*b"cypher/q"),
    u64::from_le_bytes(*b"mldsa44/"),
    u64::from_le_bytes(*b"final-qc"),
    u64::from_le_bytes(*b"v1\0\0\0\0\0\0"),
];

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn words(bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
    bytes.chunks(8).map(|part| {
        let mut word = [0; 8];
        word[..part.len()].copy_from_slice(part);
        u64::from_le_bytes(word)
    })
}

fn leaf_output(key: &[u8], message: &[u8]) -> Output {
    let mut public = PublicValues::new();
    public.commit(&LEAF_DOMAIN).commit(&1u64);
    let key: [u64; KEY_BYTES / 8] = words(key).collect::<Vec<_>>().try_into().unwrap();
    let message: [u64; 4] = words(message).collect::<Vec<_>>().try_into().unwrap();
    public.commit(&key).commit(&message);
    Output::new(public.digest())
}

// Every slot past the real witnesses repeats the same final leaf. Within a
// level, a pair entirely in that suffix has the same two public child outputs
// and the same circuit as every other such pair. The root still covers the
// complete output sequence and is checked by the existing verifier.
fn prove_pairs<T>(
    items: &[T],
    real_slots: usize,
    mut prove: impl FnMut(&[T]) -> Result<TreeProof>,
) -> Result<(Vec<TreeProof>, usize)> {
    let mut next = Vec::with_capacity(items.len() / 2);
    let mut padding: Option<TreeProof> = None;
    let mut reused = 0;
    for (index, pair) in items.chunks_exact(2).enumerate() {
        if 2 * index < real_slots {
            next.push(prove(pair)?);
        } else if let Some(proof) = &padding {
            next.push(proof.clone());
            reused += 1;
        } else {
            let proof = prove(pair)?;
            padding = Some(proof.clone());
            next.push(proof);
        }
    }
    Ok((next, reused))
}

fn aggregate(tree: &Tree<'_>, proofs: &[Proof], outputs: &[Output]) -> Result<(TreeProof, usize)> {
    let mut real_slots = proofs.len();
    let leaves: Vec<_> = outputs
        .iter()
        .enumerate()
        .map(|(index, output)| Leaf::new(&proofs[index.min(real_slots - 1)], *output))
        .collect();
    let (mut level, mut reused) = prove_pairs(&leaves, real_slots, |pair| Ok(tree.prove_first(pair)?))?;
    while level.len() > 1 {
        real_slots = real_slots.div_ceil(2);
        let (next, count) = prove_pairs(&level, real_slots, |pair| Ok(tree.prove_node(pair)?))?;
        reused += count;
        level = next;
    }
    Ok((level.pop().ok_or("missing root proof")?, reused))
}

fn run(operation: u8) -> Result<()> {
    if format!("{:x}", Sha256::digest(ELF)) != ELF_SHA256 {
        return Err("unexpected ML-DSA guest program".into());
    }
    let prove = match operation {
        0 => {
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{PROFILE}")?;
            return Ok(stdout.flush()?);
        }
        1 => true,
        2 => false,
        _ => return Err("unsupported STARK QC operation".into()),
    };
    let available = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let threads = if prove { available.min(6) } else { 1 };
    parallel::init_with_threads(NonZeroUsize::new(threads).ok_or("zero threads")?)
        .map_err(|e| format!("cannot initialize worker threads: {e:?}"))?;

    // The node sends a 32-byte signing digest, a one-byte key count, and
    // ordered keys, followed by either ordered signatures or a root proof.
    let mut input = io::stdin().lock();
    let mut digest = [0; 32];
    let mut count = [0];
    input.read_exact(&mut digest)?;
    input.read_exact(&mut count)?;
    let count = usize::from(count[0]);
    if !(2..=MAX_SIGNERS).contains(&count) {
        return Err("invalid STARK QC signer count".into());
    }
    let mut keys = vec![[0u8; KEY_BYTES]; count];
    for key in &mut keys {
        input.read_exact(key)?;
    }
    let limit = if prove { count * SIG_BYTES } else { MAX_PROOF };
    let mut payload = Vec::new();
    input.take((limit + 1) as u64).read_to_end(&mut payload)?;
    if payload.is_empty() || payload.len() > limit || (prove && payload.len() != limit) {
        return Err("invalid STARK QC payload length".into());
    }
    // Reject malformed proof framing before constructing the verifier circuits.
    let root = if prove { None } else { Some(TreeProof::from_bytes(&payload)?) };

    let mut outputs: Vec<_> = keys.iter().map(|key| leaf_output(key, &digest)).collect();
    outputs.resize(count.next_power_of_two(), outputs[count - 1]);
    let rate = Rate::new(1)?;
    let exit = leanvm::asm::Asm::new().exit().finish();
    let mut stats = Program::new(&exit, leanvm::Region::TEXT.base(), vec![], 0, 0)?.measure(&[])?;
    stats.counts = PerTable::from_fn(|table: TableId| ROWS[table.index()]);
    let leaf = LeafShape::measured(&stats, rate);
    let program = Program::from_elf(ELF)?;
    let tree = Tree::new(&program, TreeShape { leaf: leaf.clone(), arity_0: 2, arity: 2, rate, claims: None })?;
    if let Some(root) = root {
        tree.verify(&root, &outputs)?;
        return Ok(());
    }

    let prover = Prover::new(rate);
    let mut proofs = Vec::with_capacity(count);
    let leaf_start = Instant::now();
    for (index, (key, signature)) in keys.iter().zip(payload.chunks_exact(SIG_BYTES)).enumerate() {
        let mut advice = vec![1];
        advice.extend(words(key));
        advice.extend(words(&digest));
        advice.extend(words(signature));
        let proved = prover.prove(&program, &advice)?;
        if proved.output != outputs[index] || LeafShape::of(&proved.proof)? != leaf {
            return Err("unexpected ML-DSA leaf output or trace shape".into());
        }
        proofs.push(proved.proof);
    }
    let leaf_seconds = leaf_start.elapsed().as_secs_f64();
    let aggregation_start = Instant::now();
    let (root, reused) = aggregate(&tree, &proofs, &outputs)?;
    let aggregation_seconds = aggregation_start.elapsed().as_secs_f64();
    tree.verify(&root, &outputs)?;
    let proof = root.to_bytes();
    if proof.len() > MAX_PROOF {
        return Err("STARK QC proof exceeds the byte limit".into());
    }
    eprintln!(
        "STARK QC: threads={threads} signers={count} leaves={leaf_seconds:.3}s \
         aggregation={aggregation_seconds:.3}s reused_padding_nodes={reused} peak_rss_bytes={}",
        bench::peak_rss_bytes()
    );
    let mut stdout = io::stdout().lock();
    stdout.write_all(&proof)?;
    stdout.flush()?;
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn cypher_stark_qc_run(operation: u8) -> i32 {
    match panic::catch_unwind(|| run(operation)) {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            eprintln!("STARK QC worker: {err}");
            1
        }
        Err(_) => 1,
    }
}
