//! Stopping a node stops everything it started. A loop that kept running after its node was stopped would deliver and rotate
//! on a database a restarted node is also using.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

#[tokio::test]
async fn aborting_serve_stops_the_background_loops() {
    let mut solo = common::spawn("solo").await;
    solo.stop().await;
    let n = messagentic_node::node::load(&solo.data).unwrap();
    let public = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let task = tokio::spawn(messagentic_node::node::serve(n.clone(), public, private));
    // The delivery loop wakes every 500 ms and records that it did.
    for _ in 0..50 {
        if n.worker_beat.load(Ordering::Relaxed) != 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_ne!(n.worker_beat.load(Ordering::Relaxed), 0, "the delivery loop never ran");
    task.abort();
    let _ = task.await;
    tokio::time::sleep(Duration::from_millis(300)).await; // let an in-flight pass finish
    let at_stop = n.worker_beat.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(
        n.worker_beat.load(Ordering::Relaxed),
        at_stop,
        "the delivery loop is still running after the node was stopped"
    );
}
