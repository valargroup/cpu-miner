//! Zcash header assembly, nonce allocation, and Equihash solving.

use primitive_types::U256;
use sha2::{Digest, Sha256};

use crate::protocol::{JobNotification, ShareSubmission};

/// Number of bytes before the header nonce.
pub const EQUIHASH_INPUT_LENGTH: usize = 108;
/// Size of a Zcash header nonce.
pub const NONCE_LENGTH: usize = 32;
/// Size of an Equihash `(200, 9)` compressed solution.
pub const SOLUTION_LENGTH: usize = 1344;
/// Canonical CompactSize prefix for a 1344-byte byte string.
pub const SOLUTION_PREFIX: [u8; 3] = [0xfd, 0x40, 0x05];

/// Immutable work assigned by a pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MiningJob {
    /// Monotonic local generation used for cancellation.
    pub generation: u64,
    /// Pool-defined job identifier.
    pub job_id: String,
    /// Equihash input through the compact difficulty field.
    pub input: [u8; EQUIHASH_INPUT_LENGTH],
    /// Header time copied into submissions.
    pub time: [u8; 4],
    /// Pool-owned nonce prefix.
    pub nonce_1: Vec<u8>,
    /// Share target advertised for this job.
    pub target: U256,
}

impl MiningJob {
    /// Creates a job from validated Stratum fields and a target snapshot.
    pub fn new(
        generation: u64,
        notification: JobNotification,
        nonce_1: Vec<u8>,
        target: [u8; 32],
    ) -> Result<Self, WorkError> {
        if notification.version != [4, 0, 0, 0] {
            return Err(WorkError::UnsupportedVersion(notification.version));
        }
        if nonce_1.len() >= NONCE_LENGTH {
            return Err(WorkError::NoncePrefixTooLong(nonce_1.len()));
        }

        let mut input = [0; EQUIHASH_INPUT_LENGTH];
        let mut position = 0;
        for field in [
            notification.version.as_slice(),
            notification.previous_hash.as_slice(),
            notification.merkle_root.as_slice(),
            notification.commitments.as_slice(),
            notification.time.as_slice(),
            notification.bits.as_slice(),
        ] {
            let end = position + field.len();
            input[position..end].copy_from_slice(field);
            position = end;
        }
        debug_assert_eq!(position, EQUIHASH_INPUT_LENGTH);

        Ok(Self {
            generation,
            job_id: notification.job_id,
            input,
            time: notification.time,
            nonce_1,
            target: U256::from_big_endian(&target),
        })
    }

    /// Returns the miner-owned nonce suffix length.
    pub fn nonce_2_length(&self) -> usize {
        NONCE_LENGTH - self.nonce_1.len()
    }

    fn submission(
        &self,
        nonce: [u8; NONCE_LENGTH],
        solution: &[u8],
    ) -> Result<Option<ShareSubmission>, WorkError> {
        if solution.len() != SOLUTION_LENGTH {
            return Err(WorkError::InvalidSolutionLength(solution.len()));
        }
        equihash::is_valid_solution(200, 9, &self.input, &nonce, solution)?;

        let mut encoded_solution = Vec::with_capacity(SOLUTION_PREFIX.len() + SOLUTION_LENGTH);
        encoded_solution.extend_from_slice(&SOLUTION_PREFIX);
        encoded_solution.extend_from_slice(solution);

        let mut serialized_header =
            Vec::with_capacity(EQUIHASH_INPUT_LENGTH + NONCE_LENGTH + encoded_solution.len());
        serialized_header.extend_from_slice(&self.input);
        serialized_header.extend_from_slice(&nonce);
        serialized_header.extend_from_slice(&encoded_solution);

        if !meets_target(&serialized_header, self.target) {
            return Ok(None);
        }

        Ok(Some(ShareSubmission {
            job_id: self.job_id.clone(),
            time: self.time,
            nonce_2: nonce[self.nonce_1.len()..].to_vec(),
            solution: encoded_solution,
        }))
    }
}

fn meets_target(serialized_header: &[u8], target: U256) -> bool {
    let first_hash = Sha256::digest(serialized_header);
    let digest = Sha256::digest(first_hash);
    U256::from_little_endian(&digest) <= target
}

/// Disjoint little-endian nonce stream for one solver worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NonceSequence {
    nonce_1: Vec<u8>,
    nonce_2: Vec<u8>,
    step: u64,
}

impl NonceSequence {
    /// Creates a sequence partitioned by `worker_id` across `worker_count`.
    pub fn new(nonce_1: &[u8], worker_id: usize, worker_count: usize) -> Result<Self, WorkError> {
        if nonce_1.len() >= NONCE_LENGTH {
            return Err(WorkError::NoncePrefixTooLong(nonce_1.len()));
        }
        if worker_count == 0 || worker_id >= worker_count {
            return Err(WorkError::InvalidWorkerPartition);
        }

        let mut sequence = Self {
            nonce_1: nonce_1.to_vec(),
            nonce_2: vec![0; NONCE_LENGTH - nonce_1.len()],
            step: u64::try_from(worker_count).map_err(|_| WorkError::InvalidWorkerPartition)?,
        };
        let offset = u64::try_from(worker_id).map_err(|_| WorkError::InvalidWorkerPartition)?;
        add_little_endian(&mut sequence.nonce_2, offset);
        Ok(sequence)
    }

    /// Returns the current nonce and advances to this worker's next nonce.
    pub fn next_nonce(&mut self) -> [u8; NONCE_LENGTH] {
        let mut nonce = [0; NONCE_LENGTH];
        let split = self.nonce_1.len();
        nonce[..split].copy_from_slice(&self.nonce_1);
        nonce[split..].copy_from_slice(&self.nonce_2);
        add_little_endian(&mut self.nonce_2, self.step);
        nonce
    }
}

fn add_little_endian(bytes: &mut [u8], mut increment: u64) {
    for byte in bytes {
        if increment == 0 {
            break;
        }
        let increment_byte =
            u8::try_from(increment & 0xff).expect("masked increment always fits in a byte");
        let sum = u16::from(*byte) + u16::from(increment_byte);
        *byte = u8::try_from(sum & 0xff).expect("masked sum always fits in a byte");
        increment = (increment >> 8) + u64::from(sum >> 8);
    }
}

/// Result from one solver call.
#[derive(Debug)]
pub struct SolveBatch {
    /// Number of nonce attempts made.
    pub attempts: u64,
    /// Shares meeting the job's pool target.
    pub shares: Vec<ShareSubmission>,
    /// Whether the solver stopped because the job was cancelled.
    pub cancelled: bool,
}

/// Runs the Tromp solver until it finds solutions or `should_cancel` returns true.
pub fn solve_batch(
    job: &MiningJob,
    sequence: &mut NonceSequence,
    mut should_cancel: impl FnMut() -> bool,
) -> SolveBatch {
    let mut attempts = 0_u64;
    let mut solved_nonce = None;
    let solutions = equihash::tromp::solve_200_9(&job.input, || {
        if should_cancel() {
            return None;
        }
        attempts = attempts.saturating_add(1);
        let nonce = sequence.next_nonce();
        solved_nonce = Some(nonce);
        Some(nonce)
    });

    let cancelled = solutions.is_empty() && should_cancel();
    let mut shares = Vec::new();
    if let Some(nonce) = solved_nonce {
        for solution in solutions {
            match job.submission(nonce, &solution) {
                Ok(Some(submission)) => shares.push(submission),
                Ok(None) | Err(WorkError::Equihash(_)) => {}
                Err(error) => {
                    tracing::warn!(?error, "solver returned malformed candidate");
                }
            }
        }
    }

    SolveBatch {
        attempts,
        shares,
        cancelled,
    }
}

/// Runs one local one-thread solver batch for installation checks.
pub fn benchmark() -> Result<SolveBatch, WorkError> {
    let notification = JobNotification {
        job_id: "benchmark".to_owned(),
        version: [4, 0, 0, 0],
        previous_hash: [0; 32],
        merkle_root: [0; 32],
        commitments: [0; 32],
        time: [0; 4],
        bits: [0; 4],
        clean_jobs: true,
    };
    let job = MiningJob::new(0, notification, vec![0; 4], [0xff; 32])?;
    let mut sequence = NonceSequence::new(&job.nonce_1, 0, 1)?;
    Ok(solve_batch(&job, &mut sequence, || false))
}

/// Errors returned while creating or solving pool work.
#[derive(Debug, thiserror::Error)]
pub enum WorkError {
    /// The pool sent a header version this miner does not implement.
    #[error("unsupported Zcash header version {0:02x?}")]
    UnsupportedVersion([u8; 4]),
    /// The pool-owned nonce leaves no search space.
    #[error("nonce_1 is too long: {0} bytes")]
    NoncePrefixTooLong(usize),
    /// Worker identifiers do not form a valid partition.
    #[error("invalid solver worker partition")]
    InvalidWorkerPartition,
    /// A solver candidate has the wrong compressed length.
    #[error("invalid solver solution length: {0}")]
    InvalidSolutionLength(usize),
    /// Equihash verification rejected the candidate.
    #[error("invalid Equihash solution: {0}")]
    Equihash(#[from] equihash::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_sequences_preserve_prefix_and_do_not_overlap() {
        let prefix = [0xaa, 0xbb, 0xcc, 0xdd];
        let mut first = NonceSequence::new(&prefix, 0, 2).expect("valid worker");
        let mut second = NonceSequence::new(&prefix, 1, 2).expect("valid worker");

        let first_0 = first.next_nonce();
        let second_0 = second.next_nonce();
        let first_1 = first.next_nonce();
        assert_eq!(&first_0[..4], &prefix);
        assert_eq!(first_0[4], 0);
        assert_eq!(second_0[4], 1);
        assert_eq!(first_1[4], 2);
    }

    #[test]
    fn target_comparison_accepts_equality_and_rejects_harder_target() {
        let serialized_header = b"target test";
        let first_hash = Sha256::digest(serialized_header);
        let digest = Sha256::digest(first_hash);
        let exact_target = U256::from_little_endian(&digest);

        assert!(meets_target(serialized_header, exact_target));
        if exact_target > U256::zero() {
            assert!(!meets_target(serialized_header, exact_target - U256::one()));
        }
    }

    #[test]
    fn s_nomp_fixture_has_exact_header_order() {
        let notification = JobNotification {
            job_id: "cccd".to_owned(),
            version: hex::decode("04000000")
                .expect("hex")
                .try_into()
                .expect("length"),
            previous_hash: hex::decode(
                "2eeb19f662abe6841ccafba0b55015d44c78abe61261112cc5f6910000000000",
            )
            .expect("hex")
            .try_into()
            .expect("length"),
            merkle_root: hex::decode(
                "0534d0d97a57c3101439518e93f8c69be821ee0f0b7570995b95a3931232a6c9",
            )
            .expect("hex")
            .try_into()
            .expect("length"),
            commitments: hex::decode(
                "2c462cb563f9a4fca8069dc12d4e67cbaa04015e2175ddbfe55c1139bc2583c7",
            )
            .expect("hex")
            .try_into()
            .expect("length"),
            time: hex::decode("df0b2e68")
                .expect("hex")
                .try_into()
                .expect("length"),
            bits: hex::decode("67da011c")
                .expect("hex")
                .try_into()
                .expect("length"),
            clean_jobs: true,
        };
        let job = MiningJob::new(1, notification, vec![0; 4], [0xff; 32]).expect("valid fixture");
        assert_eq!(
            hex::encode(job.input),
            concat!(
                "04000000",
                "2eeb19f662abe6841ccafba0b55015d44c78abe61261112cc5f6910000000000",
                "0534d0d97a57c3101439518e93f8c69be821ee0f0b7570995b95a3931232a6c9",
                "2c462cb563f9a4fca8069dc12d4e67cbaa04015e2175ddbfe55c1139bc2583c7",
                "df0b2e68",
                "67da011c",
            )
        );
        assert_eq!(SOLUTION_PREFIX, [0xfd, 0x40, 0x05]);
    }

    #[test]
    #[ignore = "uses about 144 MB and performs a real Equihash solver run"]
    fn tromp_solver_finds_a_verified_share() {
        let result = benchmark().expect("benchmark job is valid");
        assert!(result.attempts > 0);
        assert!(!result.shares.is_empty());
    }
}
