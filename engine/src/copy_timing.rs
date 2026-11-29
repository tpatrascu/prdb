use std::sync::OnceLock;

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("PRDB_BENCH_COPY_TIMINGS").is_some_and(|v| v == "1"))
}
