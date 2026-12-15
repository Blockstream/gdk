use gdk_common::bitcoin::{blockdata::constants::genesis_block, consensus, Network};
use gdk_common::electrum_client::ElectrumApi;
use gdk_electrum::interface::ElectrumUrl;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

fn server<T: Send + 'static>(
    handle: impl FnOnce(BufReader<TcpStream>) -> T + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<T>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "client never connected");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("accept failed: {}", e),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
        handle(BufReader::new(stream))
    });
    (address, handle)
}

fn request(stream: &mut BufReader<TcpStream>) -> Value {
    let mut line = String::new();
    assert_ne!(stream.read_line(&mut line).unwrap(), 0, "client disconnected");
    serde_json::from_str(&line).unwrap()
}

fn reply(stream: &mut BufReader<TcpStream>, request: &Value, field: &str, payload: Value) {
    let mut response = json!({"jsonrpc": "2.0", "id": request["id"]});
    response[field] = payload;
    writeln!(stream.get_mut(), "{}", response).unwrap();
}

fn assert_version_request(request: &Value) {
    assert_eq!(request["method"], "server.version");
    assert!(request["params"][0].is_string());
    assert_eq!(request["params"][1], json!(["1.4", "1.6"]));
}

fn check_ping_and_header(mut stream: BufReader<TcpStream>, version: &str) {
    let version_request = request(&mut stream);
    assert_version_request(&version_request);
    reply(&mut stream, &version_request, "result", json!(["local-test", version]));

    let ping = request(&mut stream);
    assert_eq!(ping["method"], "server.ping");
    reply(&mut stream, &ping, "result", Value::Null);

    let subscribe = request(&mut stream);
    assert_eq!(subscribe["method"], "blockchain.headers.subscribe");
    let header = consensus::encode::serialize_hex(&genesis_block(Network::Regtest).header);
    reply(&mut stream, &subscribe, "result", json!({"height": 0, "hex": header}));
}

fn assert_connected(endpoint: SocketAddr, proxy: Option<&str>) {
    let result = ElectrumUrl::Plaintext(endpoint.to_string())
        .build_client(proxy, Some(2))
        .and_then(|client| {
            client.ping()?;
            Ok(client.block_headers_subscribe_raw()?)
        });
    let header = result.expect("client should negotiate, ping and receive a header");
    assert_eq!(header.height, 0);
    assert_eq!(header.header, consensus::serialize(&genesis_block(Network::Regtest).header));
}

#[test]
fn negotiates_before_ping_on_a_personal_electrum_server() {
    let (endpoint, handle) = server(|stream| check_ping_and_header(stream, "1.4"));
    assert_connected(endpoint, None);
    handle.join().unwrap();
}

#[test]
fn negotiates_through_a_loopback_socks5_proxy() {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 50001));
    let (proxy, handle) = server(move |mut stream| {
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting[0], 5);
        let mut auth_methods = vec![0; usize::from(greeting[1])];
        stream.read_exact(&mut auth_methods).unwrap();
        assert!(auth_methods.contains(&0));
        stream.get_mut().write_all(&[5, 0]).unwrap();

        let mut connect = [0; 4];
        stream.read_exact(&mut connect).unwrap();
        assert_eq!(&connect[..3], &[5, 1, 0]);
        match connect[3] {
            1 => {
                let mut addr = [0; 4];
                stream.read_exact(&mut addr).unwrap();
                assert_eq!(addr, Ipv4Addr::LOCALHOST.octets());
            }
            3 => {
                let mut length = [0];
                stream.read_exact(&mut length).unwrap();
                let mut host = vec![0; usize::from(length[0])];
                stream.read_exact(&mut host).unwrap();
                assert_eq!(&host, b"127.0.0.1");
            }
            kind => panic!("unexpected SOCKS5 address type: {}", kind),
        }
        let mut port = [0; 2];
        stream.read_exact(&mut port).unwrap();
        assert_eq!(u16::from_be_bytes(port), target.port());

        // This test double speaks Electrum on the same stream after CONNECT;
        // it never opens or forwards a connection to the requested address.
        stream.get_mut().write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        check_ping_and_header(stream, "1.6");
    });
    assert_connected(target, Some(&format!("socks5://{}", proxy)));
    handle.join().unwrap();
}

#[test]
fn stops_before_ping_when_the_server_rejects_negotiation() {
    let (endpoint, handle) = server(|mut stream| {
        let version = request(&mut stream);
        assert_version_request(&version);
        reply(
            &mut stream,
            &version,
            "error",
            json!({"code": 1, "message": "unsupported protocol version"}),
        );
        assert_eq!(stream.read(&mut [0]).unwrap(), 0, "unexpected follow-up data");
    });
    assert!(ElectrumUrl::Plaintext(endpoint.to_string()).build_client(None, Some(2)).is_err());
    handle.join().unwrap();
}

#[test]
fn configured_timeout_bounds_a_silent_negotiation() {
    let (endpoint, handle) = server(|mut stream| {
        assert_version_request(&request(&mut stream));
        // Keep the connection open without replying until the client times out.
        assert_eq!(stream.read(&mut [0]).unwrap(), 0, "unexpected follow-up data");
    });
    let started = Instant::now();
    assert!(ElectrumUrl::Plaintext(endpoint.to_string()).build_client(None, Some(1)).is_err());
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(500), "early failure: {:?}", elapsed);
    assert!(elapsed < Duration::from_secs(4), "late failure: {:?}", elapsed);
    handle.join().unwrap();
}
