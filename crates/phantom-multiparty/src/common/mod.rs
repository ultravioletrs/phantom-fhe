//! Scheme-independent multiparty protocol building blocks.

pub mod hybrid;
pub mod masking;
pub mod participant;
pub mod randomness;
pub mod replay_guard;
pub mod session;
pub mod shares;
pub mod transcript;

pub use masking::sample_uniform_mod_t;
pub use participant::{ParticipantId, ParticipantSet};
pub use randomness::{derive_common_ring_element, derive_common_rng};
pub use replay_guard::ReplayGuard;
pub use session::{ProtocolKind, SessionId, SessionState};
pub use shares::{aggregate_u64_shares_mod, Share, ShareAggregator, ShareKind};
pub use transcript::{Transcript, TranscriptHash, TranscriptMessage};
