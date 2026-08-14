//! Community benchmark execution plan, fault orchestration, and raw ledger.

#![forbid(unsafe_code)]

mod fault;
mod ledger;
mod plan;

pub use fault::*;
pub use ledger::*;
pub use plan::*;

pub const REQUIRED_METRICS: [&str; 15] = [
    "completion_time_ms_or_throughput",
    "latency_p50_ns", "latency_p95_ns", "latency_p99_ns",
    "cpu_time_ms", "cpu_cycles_per_byte", "peak_rss_bytes",
    "network_bytes_per_logical_byte", "ec_amplification", "rebuild_time_ms",
    "foreground_latency_p99_under_repair_ns", "correctness", "error_outcome",
    "raw_sample_digest", "parser_input_digest",
];
