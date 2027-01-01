//! The listener's protocol limits (ADR-1006): how they are read, and what is
//! refused before anything binds.
//!
//! **EVERY KEY IS REQUIRED and none has a value in this crate** (ADR-0569,
//! ADR-0705). The chart carries the default and renders it into the
//! environment; an absent key is a boot refusal naming the variable AND the
//! chart value, so the operator reads one in a crash log and edits the other.

mod serve_tls_rig;

use std::time::Duration;

use serve_tls_rig::lookup;
use yadgar_lifecycle::serve_tls::{ServerLimits, ServerLimitsError, LISTEN};

const CHART: &str = "server.limits";

/// The ADR-1006 values, as a chart renders them.
fn adr_1006() -> Vec<(&'static str, String)> {
    vec![
        ("LISTEN_MAX_CONCURRENT_STREAMS", "256".into()),
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", "30".into()),
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", "10".into()),
        ("LISTEN_MAX_HEADER_LIST_BYTES", "16384".into()),
        ("LISTEN_MAX_CONNECTION_AGE_SECS", "1800".into()),
    ]
}

fn with(key: &str, value: Option<&str>) -> Vec<(&'static str, String)> {
    let mut pairs: Vec<_> = adr_1006().into_iter().filter(|(k, _)| *k != key).collect();
    if let Some(v) = value {
        let k = adr_1006().into_iter().find(|(k, _)| *k == key).unwrap().0;
        pairs.push((k, v.to_string()));
    }
    pairs
}

fn read(pairs: &[(&str, String)]) -> Result<ServerLimits, ServerLimitsError> {
    ServerLimits::from_lookup(LISTEN, CHART, lookup(pairs))
}

fn refusal(pairs: &[(&str, String)]) -> String {
    read(pairs)
        .expect_err("this configuration must refuse to boot")
        .to_string()
}

const KEYS: [(&str, &str); 5] = [
    (
        "LISTEN_MAX_CONCURRENT_STREAMS",
        "server.limits.maxConcurrentStreams",
    ),
    (
        "LISTEN_KEEPALIVE_INTERVAL_SECS",
        "server.limits.keepaliveIntervalSeconds",
    ),
    (
        "LISTEN_KEEPALIVE_TIMEOUT_SECS",
        "server.limits.keepaliveTimeoutSeconds",
    ),
    (
        "LISTEN_MAX_HEADER_LIST_BYTES",
        "server.limits.maxHeaderListBytes",
    ),
    (
        "LISTEN_MAX_CONNECTION_AGE_SECS",
        "server.limits.maxConnectionAgeSeconds",
    ),
];

#[test]
fn the_adr_1006_values_read_to_what_they_name() {
    let limits = read(&adr_1006()).expect("the ADR-1006 values are in range");
    assert_eq!(limits.max_concurrent_streams(), 256);
    assert_eq!(limits.keepalive_interval(), Duration::from_secs(30));
    assert_eq!(limits.keepalive_timeout(), Duration::from_secs(10));
    assert_eq!(limits.max_header_list_bytes(), 16 * 1024);
    assert_eq!(limits.max_connection_age(), Duration::from_secs(30 * 60));
}

#[test]
fn an_absent_or_empty_key_refuses_naming_the_variable_and_the_chart_value() {
    for (var, chart) in KEYS {
        for value in [None, Some(""), Some("  ")] {
            let message = refusal(&with(var, value));
            assert!(message.contains(var), "{value:?}: {message}");
            assert!(message.contains(chart), "{value:?}: {message}");
        }
    }
}

#[test]
fn a_value_that_is_not_a_whole_number_refuses() {
    for (var, chart) in KEYS {
        for value in ["thirty", "-1", "1.5", "30s"] {
            let message = refusal(&with(var, Some(value)));
            assert!(message.contains(var), "{value}: {message}");
            assert!(message.contains(chart), "{value}: {message}");
            assert!(message.contains(value), "{value}: {message}");
        }
    }
}

/// One step past either end of each key's range refuses, naming the range.
/// That each end itself boots is checked by
/// `each_key_boots_at_its_lowest_and_highest_value`.
#[test]
fn a_value_outside_its_range_refuses_naming_the_range() {
    let ranges = [
        (
            "LISTEN_MAX_CONCURRENT_STREAMS",
            ServerLimits::MAX_CONCURRENT_STREAMS,
        ),
        (
            "LISTEN_KEEPALIVE_INTERVAL_SECS",
            ServerLimits::KEEPALIVE_INTERVAL_SECS,
        ),
        (
            "LISTEN_KEEPALIVE_TIMEOUT_SECS",
            ServerLimits::KEEPALIVE_TIMEOUT_SECS,
        ),
        (
            "LISTEN_MAX_HEADER_LIST_BYTES",
            ServerLimits::MAX_HEADER_LIST_BYTES,
        ),
        (
            "LISTEN_MAX_CONNECTION_AGE_SECS",
            ServerLimits::MAX_CONNECTION_AGE_SECS,
        ),
    ];
    for (var, range) in ranges {
        for outside in [range.start() - 1, range.end() + 1] {
            let message = refusal(&with(var, Some(&outside.to_string())));
            assert!(message.contains(var), "{outside}: {message}");
            assert!(message.contains(&range.start().to_string()), "{message}");
            assert!(message.contains(&range.end().to_string()), "{message}");
        }
    }
}

/// Overlay `overrides` on the ADR-1006 values.
fn with_all(overrides: &[(&str, u64)]) -> Vec<(&'static str, String)> {
    adr_1006()
        .into_iter()
        .map(|(k, v)| match overrides.iter().find(|(o, _)| *o == k) {
            Some((_, n)) => (k, n.to_string()),
            None => (k, v),
        })
        .collect()
}

/// Both ends of every key's range boot and read back unchanged. The ends are
/// literals, not the range consts, so a const moved by mistake fails here
/// (`the_ranges_are_the_literals_the_charts_check_against` pins the consts to
/// the same numbers). The keepalive pair carries the rule timeout < interval,
/// so each end is read against a partner that satisfies it: the interval's top
/// (3600) against the ADR-1006 timeout (10), the timeout's bottom (1) against
/// the ADR-1006 interval (30), the timeout's top (600) against the interval's
/// top (3600, above 600). The interval's floor (1) is a range value that can
/// never boot: the smallest timeout, 1, is not below it. It refuses on the
/// pair rule, and the lowest interval that boots is 2, with timeout 1.
#[test]
fn each_key_boots_at_its_lowest_and_highest_value() {
    for end in [1, 10_000] {
        let got = read(&with_all(&[("LISTEN_MAX_CONCURRENT_STREAMS", end)])).unwrap();
        assert_eq!(u64::from(got.max_concurrent_streams()), end);
    }
    for end in [1_024, 1_048_576] {
        let got = read(&with_all(&[("LISTEN_MAX_HEADER_LIST_BYTES", end)])).unwrap();
        assert_eq!(u64::from(got.max_header_list_bytes()), end);
    }
    for end in [1, 86_400] {
        let got = read(&with_all(&[("LISTEN_MAX_CONNECTION_AGE_SECS", end)])).unwrap();
        assert_eq!(got.max_connection_age(), Duration::from_secs(end));
    }
    let low = read(&with_all(&[("LISTEN_KEEPALIVE_TIMEOUT_SECS", 1)])).unwrap();
    assert_eq!(low.keepalive_timeout(), Duration::from_secs(1));
    let high = read(&with_all(&[
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", 600),
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", 3_600),
    ]))
    .unwrap();
    assert_eq!(high.keepalive_timeout(), Duration::from_secs(600));
    assert_eq!(high.keepalive_interval(), Duration::from_secs(3_600));
    let top = read(&with_all(&[("LISTEN_KEEPALIVE_INTERVAL_SECS", 3_600)])).unwrap();
    assert_eq!(top.keepalive_interval(), Duration::from_secs(3_600));
    // The interval's floor is 2: 1 is refused by the range, before the pair rule
    // runs, because no legal timeout (at least 1) is below it (yaadgaar 1488).
    let message = refusal(&with_all(&[
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", 1),
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", 1),
    ]));
    assert!(message.contains("outside 2..=3600"), "{message}");
    assert!(
        message.contains("server.limits.keepaliveIntervalSeconds"),
        "{message}"
    );
    let lowest = read(&with_all(&[
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", 2),
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", 1),
    ]))
    .unwrap();
    assert_eq!(lowest.keepalive_interval(), Duration::from_secs(2));
}

#[test]
fn every_range_admits_the_adr_1006_value() {
    assert!(ServerLimits::MAX_CONCURRENT_STREAMS.contains(&256));
    assert!(ServerLimits::KEEPALIVE_INTERVAL_SECS.contains(&30));
    assert!(ServerLimits::KEEPALIVE_TIMEOUT_SECS.contains(&10));
    assert!(ServerLimits::MAX_HEADER_LIST_BYTES.contains(&16384));
    assert!(ServerLimits::MAX_CONNECTION_AGE_SECS.contains(&1800));
}

/// A keepalive whose timeout is not below its interval would send the next
/// PING before the last one could be judged lost.
#[test]
fn a_keepalive_timeout_not_below_its_interval_refuses() {
    for timeout in ["30", "31"] {
        let mut pairs = with("LISTEN_KEEPALIVE_TIMEOUT_SECS", Some(timeout));
        pairs.retain(|(k, _)| *k != "LISTEN_KEEPALIVE_INTERVAL_SECS");
        pairs.push(("LISTEN_KEEPALIVE_INTERVAL_SECS", "30".into()));
        let message = refusal(&pairs);
        assert!(
            message.contains("LISTEN_KEEPALIVE_TIMEOUT_SECS"),
            "{message}"
        );
        assert!(
            message.contains("LISTEN_KEEPALIVE_INTERVAL_SECS"),
            "{message}"
        );
    }
    let mut pairs = with("LISTEN_KEEPALIVE_TIMEOUT_SECS", Some("29"));
    pairs.retain(|(k, _)| *k != "LISTEN_KEEPALIVE_INTERVAL_SECS");
    pairs.push(("LISTEN_KEEPALIVE_INTERVAL_SECS", "30".into()));
    read(&pairs).expect("a timeout one second below its interval boots");
}

#[test]
fn surrounding_whitespace_is_trimmed() {
    let pairs = with("LISTEN_MAX_CONCURRENT_STREAMS", Some(" 128 \n"));
    assert_eq!(read(&pairs).unwrap().max_concurrent_streams(), 128);
}

/// THE RANGES AS LITERALS (ADR-0573). Every other case here derives its bounds
/// from the consts, so a const moved by mistake would carry those cases with
/// it; charts in six repositories render-check against these numbers.
#[test]
fn the_ranges_are_the_literals_the_charts_check_against() {
    assert_eq!(ServerLimits::MAX_CONCURRENT_STREAMS, 1..=10_000);
    assert_eq!(ServerLimits::KEEPALIVE_INTERVAL_SECS, 2..=3_600);
    assert_eq!(ServerLimits::KEEPALIVE_TIMEOUT_SECS, 1..=600);
    assert_eq!(ServerLimits::MAX_HEADER_LIST_BYTES, 1_024..=1_048_576);
    assert_eq!(ServerLimits::MAX_CONNECTION_AGE_SECS, 1..=86_400);
}

/// THE CONNECTION AGE IS READ AS WHOLE SECONDS (yaadgaar #290 item 2): a
/// value off by a unit, or read from the wrong key, would rotate connections a
/// thousand times too often or never.
#[test]
fn the_connection_age_reads_whole_seconds_from_its_own_key() {
    let pairs = with("LISTEN_MAX_CONNECTION_AGE_SECS", Some("7"));
    assert_eq!(
        read(&pairs).unwrap().max_connection_age(),
        Duration::from_secs(7)
    );
    // Both ends of its range boot: the age has no cross-key constraint.
    let range = ServerLimits::MAX_CONNECTION_AGE_SECS;
    for inside in [*range.start(), *range.end()] {
        let pairs = with("LISTEN_MAX_CONNECTION_AGE_SECS", Some(&inside.to_string()));
        assert_eq!(
            read(&pairs).unwrap().max_connection_age(),
            Duration::from_secs(inside)
        );
    }
}
