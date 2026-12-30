//! A request with a nonce is work a pre-signed answer is not: a signature
//! on this node, or a request to the signer that waits up to ten seconds.
//! Anyone can send one. How much of that work is under way for a CA at one
//! time is bounded, and a request over the bound is answered `tryLater`
//! instead of joining a queue.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::header::CONTENT_TYPE;

const UPSTREAM_ANSWER: &[u8] = b"the signer's answer";
const NONCE: [u8; 16] = [7; 16];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_for_one_ca_is_bounded_and_the_rest_is_shed() {
    // A signer that takes every request and answers none until released.
    let arrived = Arc::new(AtomicUsize::new(0));
    let (release, released) = tokio::sync::watch::channel(false);
    let upstream = {
        let arrived = arrived.clone();
        axum::Router::new().route(
            "/",
            axum::routing::post(move || {
                let arrived = arrived.clone();
                let mut released = released.clone();
                async move {
                    arrived.fetch_add(1, Ordering::SeqCst);
                    let _ = released.wait_for(|go| *go).await;
                    (
                        [(CONTENT_TYPE, "application/ocsp-response")],
                        UPSTREAM_ANSWER,
                    )
                }
            }),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });

    let (app, _dir) = support::serve_with(&format!(
        "nonce_policy = \"forward\"\nforward_to = \"{url}\"\nforward_insecure = true"
    ));
    let bound = hoike_server::NONCE_WORK_PER_CA;
    let sent = bound + 40;
    let der = support::request_with(&support::cert_id("shared", 1), Some(&NONCE));
    let mut answers = tokio::task::JoinSet::new();
    for _ in 0..sent {
        let (app, der) = (app.clone(), der.clone());
        answers.spawn(async move { support::post(&app, der).await });
    }

    // The requests over the bound are answered while the signer still holds
    // every one it was sent.
    for _ in 0..sent - bound {
        let shed = tokio::time::timeout(Duration::from_secs(20), answers.join_next())
            .await
            .expect("requests over the bound wait for the signer")
            .unwrap()
            .unwrap();
        assert_eq!(shed, hoike_core::TRY_LATER);
    }
    for _ in 0..200 {
        if arrived.load(Ordering::SeqCst) >= bound {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(arrived.load(Ordering::SeqCst), bound, "sent to the signer");

    // A pre-signed answer needs none of that work and is not held up.
    let stored = support::post(&app, support::request(&support::cert_id("shared", 1))).await;
    assert_eq!(stored, b"stored");

    release.send(true).unwrap();
    while let Some(answer) = answers.join_next().await {
        assert_eq!(answer.unwrap(), UPSTREAM_ANSWER);
    }
    assert_eq!(arrived.load(Ordering::SeqCst), bound);

    // The work done, the next request is forwarded again.
    assert_eq!(support::post(&app, der).await, UPSTREAM_ANSWER);
}
