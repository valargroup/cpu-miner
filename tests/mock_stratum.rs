//! End-to-end ZIP-301 framing against a local mock pool.

use cpu_miner::{
    protocol::{self, Notification, ServerMessage, ShareSubmission},
    work::SOLUTION_PREFIX,
};
use futures::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{Framed, LinesCodec};

#[tokio::test]
async fn handles_early_s_nomp_messages_and_submission_response() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock pool");
    let address = listener.local_addr().expect("mock pool address");

    let pool = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept miner");
        let mut framed = Framed::new(stream, LinesCodec::new());

        let subscribe = framed
            .next()
            .await
            .expect("subscribe frame")
            .expect("valid subscribe frame");
        let subscribe: serde_json::Value =
            serde_json::from_str(&subscribe).expect("subscribe JSON");
        assert_eq!(subscribe["method"], "mining.subscribe");
        assert_eq!(subscribe["params"][3], address.port());

        framed
            .send(r#"{"id":1,"result":[null,"01020304"],"error":null}"#.to_owned())
            .await
            .expect("subscription response");
        framed
            .send(
                r#"{"id":null,"method":"mining.set_target","params":["fa00000000000000000000000000000000000000000000000000000000000000"]}"#
                    .to_owned(),
            )
            .await
            .expect("early target");
        framed
            .send(
                r#"{"id":null,"method":"mining.notify","params":["cccd","04000000","2eeb19f662abe6841ccafba0b55015d44c78abe61261112cc5f6910000000000","0534d0d97a57c3101439518e93f8c69be821ee0f0b7570995b95a3931232a6c9","2c462cb563f9a4fca8069dc12d4e67cbaa04015e2175ddbfe55c1139bc2583c7","df0b2e68","67da011c",true,false,null]}"#
                    .to_owned(),
            )
            .await
            .expect("early job");

        let authorize = framed
            .next()
            .await
            .expect("authorize frame")
            .expect("valid authorize frame");
        let authorize: serde_json::Value =
            serde_json::from_str(&authorize).expect("authorize JSON");
        assert_eq!(authorize["method"], "mining.authorize");
        framed
            .send(r#"{"id":2,"result":true,"error":null}"#.to_owned())
            .await
            .expect("authorization response");

        let submit = framed
            .next()
            .await
            .expect("submit frame")
            .expect("valid submit frame");
        let submit: serde_json::Value = serde_json::from_str(&submit).expect("submit JSON");
        assert_eq!(submit["method"], "mining.submit");
        assert_eq!(
            submit["params"][4].as_str().expect("solution string").len(),
            (3 + 1344) * 2
        );
        framed
            .send(r#"{"id":3,"result":true,"error":null}"#.to_owned())
            .await
            .expect("share response");
    });

    let stream = TcpStream::connect(address)
        .await
        .expect("connect mock pool");
    let mut framed = Framed::new(stream, LinesCodec::new());
    framed
        .send(
            protocol::subscribe_request(1, "cpu-miner/test", "127.0.0.1", address.port())
                .expect("encode subscribe"),
        )
        .await
        .expect("send subscribe");

    let subscribe = next_message(&mut framed).await;
    let ServerMessage::Response(subscribe) = subscribe else {
        panic!("expected subscription response");
    };
    assert_eq!(
        subscribe.subscription().expect("subscription").nonce_1,
        [1, 2, 3, 4]
    );

    let target = next_message(&mut framed).await;
    assert!(matches!(
        target,
        ServerMessage::Notification(Notification::SetTarget(_))
    ));
    let job = next_message(&mut framed).await;
    assert!(matches!(
        job,
        ServerMessage::Notification(Notification::Job(_))
    ));

    framed
        .send(protocol::authorize_request(2, "address.worker", "x").expect("encode authorize"))
        .await
        .expect("send authorize");
    let ServerMessage::Response(authorization) = next_message(&mut framed).await else {
        panic!("expected authorization response");
    };
    assert!(authorization.accepted().expect("accepted authorization"));

    let mut solution = SOLUTION_PREFIX.to_vec();
    solution.resize(3 + 1344, 0);
    framed
        .send(
            protocol::submit_request(
                3,
                "address.worker",
                &ShareSubmission {
                    job_id: "cccd".to_owned(),
                    time: [0xdf, 0x0b, 0x2e, 0x68],
                    nonce_2: vec![0; 28],
                    solution,
                },
            )
            .expect("encode submit"),
        )
        .await
        .expect("send submit");
    let ServerMessage::Response(submission) = next_message(&mut framed).await else {
        panic!("expected submission response");
    };
    assert!(submission.accepted().expect("accepted share"));

    pool.await.expect("mock pool task");
}

async fn next_message(framed: &mut Framed<TcpStream, LinesCodec>) -> ServerMessage {
    let line = framed
        .next()
        .await
        .expect("server message")
        .expect("valid frame");
    protocol::parse_server_message(&line).expect("valid server message")
}

#[tokio::test]
async fn rejects_oversized_pool_frames() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock pool");
    let address = listener.local_addr().expect("mock pool address");
    let pool = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;

        let (mut stream, _) = listener.accept().await.expect("accept miner");
        let oversized = vec![b'x'; protocol::MAX_LINE_LENGTH + 1];
        stream.write_all(&oversized).await.expect("write oversized");
        stream.write_all(b"\n").await.expect("write delimiter");
    });

    let stream = TcpStream::connect(address)
        .await
        .expect("connect mock pool");
    let mut framed = Framed::new(
        stream,
        LinesCodec::new_with_max_length(protocol::MAX_LINE_LENGTH),
    );
    assert!(
        framed
            .next()
            .await
            .expect("codec reports an error")
            .is_err(),
        "oversized frames must be rejected"
    );
    pool.await.expect("mock pool task");
}
