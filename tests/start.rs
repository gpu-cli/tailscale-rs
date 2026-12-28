//! What is left of a device whose start is given up.

use std::time::Duration;

use tailscale::{Config, Device};
use tokio::{io::AsyncReadExt, net::TcpListener, runtime::Handle, time};

/// How long the start is waited for, and how long its end may take.
const START: Duration = Duration::from_millis(500);
const STOP: Duration = Duration::from_secs(10);

/// Give up a start with the control server at `port`, and wait until nothing of it runs.
async fn give_up(port: u16) {
    let before = Handle::current().metrics().num_alive_tasks();
    let config = Config {
        control_server_url: format!("http://127.0.0.1:{port}").parse().unwrap(),
        ..Default::default()
    };

    assert!(
        time::timeout(START, Device::new(&config, None))
            .await
            .is_err(),
        "it cannot start"
    );
    assert!(Handle::current().metrics().num_alive_tasks() > before);

    let stopped = time::timeout(STOP, async {
        while Handle::current().metrics().num_alive_tasks() > before {
            time::sleep(Duration::from_millis(10)).await;
        }
    });
    assert!(
        stopped.await.is_ok(),
        "{} tasks still run",
        Handle::current().metrics().num_alive_tasks() - before
    );
}

/// The control server takes the connection and never answers.
#[tokio::test]
async fn a_start_given_up_with_a_silent_server_leaves_nothing() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();

    let (_, taken) = tokio::join!(give_up(port), async {
        time::timeout(STOP, server.accept())
            .await
            .unwrap()
            .unwrap()
            .0
    });

    let mut taken = taken;
    let ended = time::timeout(STOP, taken.read_to_end(&mut Vec::new())).await;
    assert!(ended.is_ok(), "the connection stays open");
}

/// Nothing listens where the control server should be.
#[tokio::test]
async fn a_start_given_up_with_no_server_leaves_nothing() {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);

    give_up(port).await;
}
