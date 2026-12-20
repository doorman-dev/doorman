use std::{
    collections::HashMap,
    env,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Clone, Debug)]
pub struct CircuitEntry {
    pub failures: u64,
    pub opened_at: Option<Instant>,
    pub state: CircuitState,
    /// Bumped every time the circuit opens. Results reported for a request
    /// admitted under an older generation no longer describe this circuit.
    pub generation: u64,
    /// When the current half-open trial request was admitted.
    pub probe_started_at: Option<Instant>,
}

impl Default for CircuitEntry {
    fn default() -> Self {
        Self {
            failures: 0,
            opened_at: None,
            state: CircuitState::Closed,
            generation: 0,
            probe_started_at: None,
        }
    }
}

/// Generation-agnostic admission check, kept for callers that do not track
/// the generation they were admitted under.
pub fn check(circuits: &Mutex<HashMap<String, CircuitEntry>>, key: &str) -> bool {
    admit(circuits, key).is_some()
}

/// Admits a request and returns the circuit generation it runs under, or
/// `None` while the circuit is open. A half-open circuit admits a single trial
/// at a time; a trial that never reports (for example a cancelled request) is
/// replaced once the open timeout elapses again.
pub fn admit(circuits: &Mutex<HashMap<String, CircuitEntry>>, key: &str) -> Option<u64> {
    if !enabled() {
        return Some(0);
    }
    let Ok(mut circuits) = circuits.lock() else {
        return None;
    };
    let entry = circuits.entry(key.to_owned()).or_default();
    match entry.state {
        CircuitState::Closed => Some(entry.generation),
        CircuitState::Open => {
            let elapsed = entry.opened_at.map(|opened| opened.elapsed());
            if elapsed.is_some_and(|elapsed| elapsed >= open_duration()) {
                entry.state = CircuitState::HalfOpen;
                entry.failures = 0;
                entry.probe_started_at = Some(Instant::now());
                Some(entry.generation)
            } else {
                None
            }
        }
        CircuitState::HalfOpen => {
            let trial_abandoned = entry
                .probe_started_at
                .is_none_or(|started| started.elapsed() >= open_duration());
            if trial_abandoned {
                entry.probe_started_at = Some(Instant::now());
                Some(entry.generation)
            } else {
                None
            }
        }
    }
}

pub fn record_success(circuits: &Mutex<HashMap<String, CircuitEntry>>, key: &str) {
    apply_success(circuits, key, None);
}

/// Records a success only if the circuit has not reopened since admission.
pub fn record_success_for(
    circuits: &Mutex<HashMap<String, CircuitEntry>>,
    key: &str,
    generation: u64,
) {
    apply_success(circuits, key, Some(generation));
}

pub fn record_failure(circuits: &Mutex<HashMap<String, CircuitEntry>>, key: &str) {
    apply_failure(circuits, key, None);
}

/// Records a failure only if the circuit has not reopened since admission.
pub fn record_failure_for(
    circuits: &Mutex<HashMap<String, CircuitEntry>>,
    key: &str,
    generation: u64,
) {
    apply_failure(circuits, key, Some(generation));
}

fn apply_success(
    circuits: &Mutex<HashMap<String, CircuitEntry>>,
    key: &str,
    generation: Option<u64>,
) {
    if !enabled() {
        return;
    }
    if let Ok(mut circuits) = circuits.lock() {
        let entry = circuits.entry(key.to_owned()).or_default();
        if generation.is_some_and(|generation| generation != entry.generation) {
            return;
        }
        entry.failures = 0;
        entry.opened_at = None;
        entry.probe_started_at = None;
        entry.state = CircuitState::Closed;
    }
}

fn apply_failure(
    circuits: &Mutex<HashMap<String, CircuitEntry>>,
    key: &str,
    generation: Option<u64>,
) {
    if !enabled() {
        return;
    }
    if let Ok(mut circuits) = circuits.lock() {
        let entry = circuits.entry(key.to_owned()).or_default();
        if generation.is_some_and(|generation| generation != entry.generation) {
            return;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.state == CircuitState::HalfOpen || entry.failures >= threshold() {
            if entry.state != CircuitState::Open {
                entry.generation = entry.generation.wrapping_add(1);
            }
            entry.state = CircuitState::Open;
            entry.opened_at = Some(Instant::now());
            entry.probe_started_at = None;
        }
    }
}

pub fn reset(circuits: &Mutex<HashMap<String, CircuitEntry>>) {
    if let Ok(mut circuits) = circuits.lock() {
        circuits.clear();
    }
}

fn enabled() -> bool {
    !env::var("CIRCUIT_BREAKER_ENABLED")
        .ok()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("false"))
}

fn threshold() -> u64 {
    // The pinned int() parse keeps zero and negative thresholds, which open the
    // circuit on the first failure.
    env::var("CIRCUIT_BREAKER_THRESHOLD")
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .map_or(5, |value| u64::try_from(value.max(1)).unwrap_or(1))
}

fn open_duration() -> Duration {
    Duration::from_secs_f64(
        env::var("CIRCUIT_BREAKER_TIMEOUT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(30.0_f64)
            .max(0.0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closes_on_success() {
        let circuits = Mutex::new(HashMap::new());
        record_failure(&circuits, "api");
        record_success(&circuits, "api");
        assert_eq!(circuits.lock().unwrap()["api"].state, CircuitState::Closed);
    }

    #[test]
    fn opens_after_failures_then_half_open_failure_reopens_like_python() {
        let circuits = Mutex::new(HashMap::new());
        for _ in 0..5 {
            record_failure(&circuits, "api");
        }
        assert!(!check(&circuits, "api"));
        assert_eq!(circuits.lock().unwrap()["api"].state, CircuitState::Open);

        // Advance the open timestamp past the default timeout without making
        // this policy regression wait for wall-clock time.
        circuits.lock().unwrap().get_mut("api").unwrap().opened_at =
            Some(Instant::now() - Duration::from_secs(31));
        assert!(check(&circuits, "api"));
        assert_eq!(
            circuits.lock().unwrap()["api"].state,
            CircuitState::HalfOpen
        );

        record_failure(&circuits, "api");
        assert_eq!(circuits.lock().unwrap()["api"].state, CircuitState::Open);
        assert!(!check(&circuits, "api"));
    }

    #[test]
    fn half_open_admits_a_single_trial() {
        let circuits = Mutex::new(HashMap::new());
        for _ in 0..5 {
            record_failure(&circuits, "api");
        }
        circuits.lock().unwrap().get_mut("api").unwrap().opened_at =
            Some(Instant::now() - Duration::from_secs(31));
        let trial = admit(&circuits, "api").expect("first request after cooldown is the trial");
        assert!(admit(&circuits, "api").is_none());
        assert!(!check(&circuits, "api"));
        record_success_for(&circuits, "api", trial);
        assert_eq!(circuits.lock().unwrap()["api"].state, CircuitState::Closed);
        assert!(check(&circuits, "api"));
    }

    #[test]
    fn abandoned_half_open_trial_is_replaced_after_timeout() {
        let circuits = Mutex::new(HashMap::new());
        for _ in 0..5 {
            record_failure(&circuits, "api");
        }
        circuits.lock().unwrap().get_mut("api").unwrap().opened_at =
            Some(Instant::now() - Duration::from_secs(31));
        assert!(admit(&circuits, "api").is_some());
        circuits
            .lock()
            .unwrap()
            .get_mut("api")
            .unwrap()
            .probe_started_at = Some(Instant::now() - Duration::from_secs(31));
        assert!(admit(&circuits, "api").is_some());
    }

    #[test]
    fn stale_results_do_not_change_a_reopened_circuit() {
        let circuits = Mutex::new(HashMap::new());
        let before_open = admit(&circuits, "api").unwrap();
        for _ in 0..5 {
            record_failure(&circuits, "api");
        }
        record_success_for(&circuits, "api", before_open);
        assert_eq!(circuits.lock().unwrap()["api"].state, CircuitState::Open);
        let opened_at = circuits.lock().unwrap()["api"].opened_at;
        record_failure_for(&circuits, "api", before_open);
        assert_eq!(circuits.lock().unwrap()["api"].opened_at, opened_at);
    }
}
