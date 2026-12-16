#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use liberatehw_transport::{LanUdpAdapter, TransportAdapter};
use tokio::net::UdpSocket;

#[tokio::test]
async fn test_lan_udp_adapter_roundtrip_against_local_ephemeral_socket() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        let mut reply = buf[..n].to_vec();
        reply.push(0xAC);
        server.send_to(&reply, peer).await.unwrap();
    });

    let mut client = LanUdpAdapter::connect(addr, Duration::from_secs(1))
        .await
        .unwrap();
    let rx = client.send("udp", &[0x7E, 0x01, 0x08]).await.unwrap();
    assert_eq!(rx, Some(vec![0x7E, 0x01, 0x08, 0xAC]));
    server_task.await.unwrap();
}
