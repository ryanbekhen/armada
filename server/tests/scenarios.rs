//! The control plane's recorded scenarios replayed against the server.
//! tests/testdata/scenarios holds every step a scenario took at the
//! server's boundaries (calls of the API, fake agents' sessions, the
//! store's methods, clock moves, passes, the fake etcd membership) and
//! the recorded answer to each. Each recording is replayed here against
//! armada-server-parity on a member of the state of the test's own: an
//! armada-kv member in the test's process (ADR 0057); every answer,
//! normalized as the transcripts were, must equal the recorded one.
//! ARMADA_SCENARIO=NAME replays only the recordings whose names contain
//! NAME.

mod replay;

use std::path::Path;

use replay::member::Member;
use replay::run::{Fixture, Shared, replay};

#[test]
fn scenarios() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/scenarios");
    let mut fixtures = Vec::new();
    for e in std::fs::read_dir(&dir).expect("the recordings") {
        let p = e.expect("a recording").path();
        if p.extension().is_some_and(|x| x == "json") {
            let f = Fixture::parse(&std::fs::read(&p).expect("read a recording"))
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            fixtures.push(f);
        }
    }
    fixtures.sort_by(|a, b| a.name.cmp(&b.name));
    assert!(!fixtures.is_empty(), "no recordings in {}", dir.display());
    let only = std::env::var("ARMADA_SCENARIO").unwrap_or_default();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("a runtime");
    rt.block_on(async {
        let mut member =
            Member::start(Path::new(env!("CARGO_TARGET_TMPDIR")).join("scenarios-state"))
                .expect("start the state's member");
        let client = member.ready().await.expect("the state's member ready");
        let shared = Shared {
            client,
            socket: member.socket(),
            n: Default::default(),
        };
        let (mut failed, mut ran, mut skipped) = (Vec::new(), 0, Vec::new());
        for f in &fixtures {
            if !only.is_empty() && !f.name.contains(&only) {
                continue;
            }
            if let Some(why) = &f.skip {
                skipped.push(format!("{} ({why})", f.name));
                continue;
            }
            ran += 1;
            match replay(&shared, f).await {
                Ok(d) if d.is_empty() => eprintln!("scenarios: {} ok", f.name),
                Ok(d) => {
                    eprintln!(
                        "scenarios: {} differs from the recording:\n{}",
                        f.name,
                        d.join("\n")
                    );
                    failed.push(f.name.clone());
                }
                Err(e) => {
                    eprintln!("scenarios: {} failed: {e}", f.name);
                    failed.push(f.name.clone());
                }
            }
        }
        for s in &skipped {
            eprintln!("scenarios: skipped {s}");
        }
        drop(member);
        assert!(
            failed.is_empty(),
            "{} of {ran} scenarios differ from their recordings: {}",
            failed.len(),
            failed.join(", ")
        );
    });
}

/// The server's terms on a member of the test's own (replay/terms.rs).
#[test]
fn terms() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    rt.block_on(async {
        let mut member = Member::start(Path::new(env!("CARGO_TARGET_TMPDIR")).join("terms-state"))
            .expect("start the state's member");
        let client = member.ready().await.expect("the state's member ready");
        let res = replay::terms::terms(client, &member.socket()).await;
        drop(member);
        if let Err(e) = res {
            panic!("terms: {e}");
        }
    });
}
