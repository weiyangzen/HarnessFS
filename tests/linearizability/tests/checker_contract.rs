use harnessfs_failover_linearizability::{
    check_history, FROZEN_FAILOVER_RECONNECT_DEADLINE_TICKS,
};

fn valid_history() -> String {
    r#"HFS_FAILOVER_HISTORY_V1
meta case=fixture-three-voter
meta topology=three-voter
meta voters=3
meta storage-voters=3
meta independent-voter-domains=3
meta quorum=2
meta failure-mask=1
meta advertised-majority=true
meta outage-status=electing
meta deadline-ticks=8
meta quorum-available-at=5
meta leader-ready-at=9
meta reconnected-at=11
meta final-generation=4
meta final-value=77
attempt id=base client=100 sequence=1 value=11 invoke=1 finish=2 outcome=committed side=majority credential-term=1 callback=healthy from=0 to=1
attempt id=lost client=100 sequence=2 value=22 invoke=3 finish=4 outcome=reply-lost side=majority credential-term=1 callback=healthy from=1 to=2
event kind=partition at=5 reachable-mask=6
event kind=callback-loss at=6 client=100 side=minority
cache client=100 at=7 kind=write side=minority credential-term=1 callback=lost outcome=denied-callback generation=2
attempt id=minority client=103 sequence=1 value=33 invoke=7 finish=8 outcome=refused-minority side=minority credential-term=1 callback=healthy from=2 to=2
event kind=election at=9 term=2
attempt id=callback client=100 sequence=3 value=44 invoke=9 finish=10 outcome=refused-callback side=majority credential-term=2 callback=lost from=2 to=2
attempt id=stale client=102 sequence=1 value=55 invoke=9 finish=10 outcome=refused-stale side=majority credential-term=1 callback=healthy from=2 to=2
event kind=reconnect at=11 client=100 term=2
attempt id=lost client=100 sequence=2 value=22 invoke=12 finish=13 outcome=deduplicated side=majority credential-term=1 callback=healthy from=1 to=2
attempt id=minority-post-recovery client=103 sequence=2 value=88 invoke=12 finish=13 outcome=refused-minority side=minority credential-term=2 callback=healthy from=2 to=2
attempt id=concurrent-a client=100 sequence=3 value=66 invoke=14 finish=18 outcome=committed side=majority credential-term=2 callback=healthy from=2 to=3
attempt id=concurrent-b client=101 sequence=1 value=77 invoke=15 finish=17 outcome=committed side=majority credential-term=2 callback=healthy from=3 to=4
"#
    .to_string()
}

#[test]
fn valid_nonempty_history_is_linearizable() {
    assert_eq!(FROZEN_FAILOVER_RECONNECT_DEADLINE_TICKS, 8);
    let report = check_history(&valid_history()).expect("valid history");
    assert_eq!(report.topology, "three-voter");
    assert_eq!(report.logical_mutations, 4);
    assert_eq!(report.lost_reply_retries, 1);
    assert_eq!(report.refused_mutations, 4);
}

#[test]
fn a_minority_transition_is_rejected() {
    let invalid = valid_history().replace(
        "outcome=refused-minority side=minority credential-term=1 callback=healthy from=2 to=2",
        "outcome=refused-minority side=minority credential-term=1 callback=healthy from=2 to=3",
    );
    let error = check_history(&invalid).expect_err("minority changed state");
    assert!(error.to_string().contains("refused attempt changed"));
}

#[test]
fn a_non_linearizable_generation_is_rejected() {
    let invalid = valid_history().replace(
        "value=77 invoke=15 finish=17 outcome=committed side=majority credential-term=2 callback=healthy from=3 to=4",
        "value=77 invoke=15 finish=17 outcome=committed side=majority credential-term=2 callback=healthy from=2 to=3",
    );
    let error = check_history(&invalid).expect_err("double generation");
    assert!(error.to_string().contains("no legal linearization"));
}

#[test]
fn lost_reply_must_deduplicate_exactly_once() {
    let invalid = valid_history().replace(
        "outcome=deduplicated side=majority credential-term=1",
        "outcome=committed side=majority credential-term=2",
    );
    let error = check_history(&invalid).expect_err("double commit");
    assert!(error.to_string().contains("primary transitions"));
}

#[test]
fn deadline_and_callback_cache_contracts_are_frozen() {
    let deadline = valid_history().replace("meta deadline-ticks=8", "meta deadline-ticks=9");
    assert!(check_history(&deadline)
        .expect_err("changed deadline")
        .to_string()
        .contains("frozen failover/reconnection deadline"));

    let cache = valid_history().replace("outcome=denied-callback", "outcome=served");
    assert!(check_history(&cache)
        .expect_err("cache served")
        .to_string()
        .contains("permitted cached write access"));
}
