//! FragglePacket statistical foundations library (`src/stats/`).
//!
//! Provides mathematically rigorous, non-parametric, deterministic statistics:
//! 1. Minimum-sample gating and withholding (`gate`)
//! 2. Seedable bootstrap confidence intervals (`bootstrap`)
//! 3. Open-loop prober schedules and Coordinated Omission correction (`schedule`)
//! 4. Online CUSUM change-point tracking (`cusum`)
//! 5. Offline PELT changepoint segmentation (`pelt`)
//! 6. Non-parametric Mann-Whitney U test with small-sample withholding (`mann_whitney`)
//! 7. Time-series flap detection engine (`flap_detect`)

pub mod gate;
pub mod bootstrap;
pub mod schedule;
pub mod cusum;
pub mod pelt;
pub mod mann_whitney;
pub mod flap_detect;

pub use gate::{gated_percentile, min_sample_for_percentile, percentile_sorted, GatedMetric};
pub use bootstrap::{bootstrap_ci, BootstrapCi, BootstrapConfig, StatisticKind};
pub use schedule::{
    correct_coordinated_omission, correct_coordinated_omission_secs, OpenLoopSchedule,
    ProbeSlotResult,
};
pub use cusum::{CusumAlarm, CusumDirection, OnlineCusum};
pub use pelt::{pelt, PeltChangePoint, Segment};
pub use mann_whitney::{mann_whitney_u, MannWhitneyResult, MannWhitneyStats};
pub use flap_detect::{
    detect_flaps, parse_series_input, FlapChangePoint, FlapDetectOutcome, FlapMethod,
};
