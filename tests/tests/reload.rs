//! Hot reload: valid changes apply, invalid ones keep the running configuration.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::{request, send};
use openfirewall_integration::fixture::{Fixture, addr};

fn config(backend: std::net::SocketAddr, host: &str) -> String {
    format!(
        "version: 1\nlisteners:\n  - {{ name: internal, bind: ['127.0.0.1:0'], tls: off }}\n\
         include: ['sites/*.yml']\n\
         sites:\n  - {{ name: main, hosts: [{host}], upstream: 'http://{backend}', policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n"
    )
}

async fn status(server: &openfirewall_proxy::Server, host: &str) -> StatusCode {
    send(addr(server), request("GET", "/", &[("host", host)]))
        .await
        .status
}

#[tokio::test]
async fn reload_applies_valid_and_rejects_invalid_config() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&config(backend.addr, "old.test"));
    let server = fixture.start().await;
    assert_eq!(status(&server, "old.test").await, StatusCode::OK);

    fixture.write("openfirewall.yml", &config(backend.addr, "new.test"));
    fixture.write(
        "sites/extra.yml",
        &format!(
            "version: 1\nsites:\n  - {{ name: extra, hosts: [extra.test], upstream: 'http://{}', policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n",
            backend.addr
        ),
    );
    server.reload().await.unwrap();
    assert_eq!(status(&server, "old.test").await, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(status(&server, "new.test").await, StatusCode::OK);
    assert_eq!(status(&server, "extra.test").await, StatusCode::OK);

    fixture.write(
        "sites/extra.yml",
        "version: 1\nsites:\n  - { name: dup, hosts: [new.test], upstream: x, policy: { type: rules, rules: [{ name: all, match: { path_prefix: / }, action: allow }] } }\n",
    );
    assert!(server.reload().await.is_err());
    assert_eq!(
        status(&server, "new.test").await,
        StatusCode::OK,
        "previous config still active"
    );

    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn file_changes_trigger_reload() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&config(backend.addr, "old.test"));
    let server = fixture.start().await;
    server.watch_files().unwrap();

    fixture.write("openfirewall.yml", &config(backend.addr, "watched.test"));
    let mut reloaded = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if status(&server, "watched.test").await == StatusCode::OK {
            reloaded = true;
            break;
        }
    }
    assert!(reloaded, "file change was not picked up within 5 s");
    server.shutdown(Duration::from_secs(1)).await;
}
