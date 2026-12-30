//! What a client of the public listener can make a node hold for a POST:
//! no more of a body than a request may be long, and not for as long as
//! the client cares to take over sending it.

mod support;

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{Request, StatusCode};
use hyper::body::Frame;
use tower::ServiceExt;

/// A request body of `chunks` pieces of 16 KiB that counts the pieces taken
/// from it, and after the last one either ends or never says anything more.
struct Pieces {
    left: usize,
    taken: Arc<AtomicUsize>,
    then_stall: bool,
}

const PIECE: usize = 16 * 1024;

impl hyper::body::Body for Pieces {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.left == 0 {
            return if self.then_stall {
                Poll::Pending
            } else {
                Poll::Ready(None)
            };
        }
        self.left -= 1;
        self.taken.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![0x30; PIECE])))))
    }
}

async fn post_pieces(app: &axum::Router, body: Pieces) -> Vec<u8> {
    let response = app
        .clone()
        .oneshot(
            Request::post("/")
                .header("content-type", "application/ocsp-request")
                .body(axum::body::Body::new(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec()
}

/// `server.max_request` (8192 by default) is how long a request may be. A
/// megabyte sent to the listener is refused once that much has arrived, not
/// after all of it has been taken into memory.
#[tokio::test]
async fn a_post_body_is_read_no_further_than_a_request_may_be_long() {
    let (app, _dir) = support::serve();
    let taken = Arc::new(AtomicUsize::new(0));
    let body = Pieces {
        left: 64,
        taken: taken.clone(),
        then_stall: false,
    };
    assert_eq!(post_pieces(&app, body).await, hoike_core::MALFORMED_REQUEST);
    let taken = taken.load(Ordering::Relaxed);
    assert!(
        taken <= 2,
        "{} octets of a refused body were read",
        taken * PIECE
    );

    // A request as long as one may be is still read whole and answered.
    let stored = support::post(&app, support::request(&support::cert_id("shared", 1))).await;
    assert_eq!(stored, b"stored");
}

/// A client that starts a body and stops sending is answered, and its
/// request let go of, after a fixed time.
#[tokio::test(start_paused = true)]
async fn a_post_body_that_stops_arriving_is_given_up_on() {
    let (app, _dir) = support::serve();
    let body = Pieces {
        left: 0,
        taken: Arc::new(AtomicUsize::new(0)),
        then_stall: true,
    };
    let answered = tokio::time::timeout(Duration::from_secs(120), post_pieces(&app, body))
        .await
        .expect("a stalled body holds its request for as long as the client likes");
    assert_eq!(answered, hoike_core::MALFORMED_REQUEST);
}
