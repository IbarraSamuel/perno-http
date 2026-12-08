use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::header::{CONTENT_LENGTH, DATE};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static HELLO_BYTES: &[u8] = b"Hello, World!";

fn load_certs(path: &str) -> Vec<CertificateDer<'static>> {
    let f = File::open(path).expect("open cert");
    let mut rd = BufReader::new(f);
    rustls_pemfile::certs(&mut rd)
        .map(|c| c.expect("parse cert"))
        .collect()
}

fn load_key(path: &str) -> PrivateKeyDer<'static> {
    let f = File::open(path).expect("open key");
    let mut rd = BufReader::new(f);
    rustls_pemfile::private_key(&mut rd)
        .expect("read key")
        .expect("missing private key")
}

fn build_tls_acceptor(cert_path: &str, key_path: &str, alpn: &[&[u8]]) -> TlsAcceptor {
    let certs = load_certs(cert_path);
    let key = load_key(key_path);
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("cert+key");
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    TlsAcceptor::from(Arc::new(cfg))
}

fn build_tls_client_config(ca_path: &str, alpn: &[&[u8]]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for c in load_certs(ca_path) {
        roots.add(c).expect("add root ca");
    }
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    cfg
}

async fn handle_hello(_req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let mut resp = Response::new(Full::new(Bytes::from_static(HELLO_BYTES)));
    *resp.status_mut() = StatusCode::OK;
    let date_val = httpdate::fmt_http_date(SystemTime::now());
    resp.headers_mut().insert(DATE, date_val.parse().unwrap());
    resp.headers_mut()
        .insert(CONTENT_LENGTH, "13".parse().unwrap());
    Ok(resp)
}

async fn run_server(
    mode: &str,
    port: u16,
    cert: &str,
    key: &str,
    ready_file: &str,
) {
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let listener = TcpListener::bind(addr).await.unwrap();
    let local_port = listener.local_addr().unwrap().port();
    if !ready_file.is_empty() {
        std::fs::write(ready_file, format!("{}", local_port)).ok();
    }
    println!("READY {}", local_port);

    let acceptor = if mode == "server-h1-tls" {
        Some(build_tls_acceptor(cert, key, &[b"http/1.1"]))
    } else if mode == "server-h2-tls" {
        Some(build_tls_acceptor(cert, key, &[b"h2"]))
    } else {
        None
    };

    let h2_only = mode == "server-h2c" || mode == "server-h2-tls";
    let h1_only = mode == "server-h1" || mode == "server-h1-tls";
    let is_stream = mode == "server-stream";

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let _ = stream.set_nodelay(true);
        let acc = acceptor.clone();

        tokio::spawn(async move {
            if let Some(a) = acc {
                let Ok(tls) = a.accept(stream).await else { return };
                let io = TokioIo::new(tls);
                if h2_only {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service_fn(handle_hello))
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service_fn(handle_hello))
                        .await;
                }
            } else {
                let io = TokioIo::new(stream);
                if h1_only {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service_fn(handle_hello))
                        .await;
                } else if h2_only {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service_fn(handle_hello))
                        .await;
                } else if is_stream {
                    let chunk = Bytes::from(vec![b'A'; 16384]);
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let c = chunk.clone();
                        async move {
                            let body = StreamChunksBody { chunk: c, rem: 4 };
                            let mut resp = Response::new(body);
                            let date_val = httpdate::fmt_http_date(SystemTime::now());
                            resp.headers_mut().insert(DATE, date_val.parse().unwrap());
                            Ok::<_, hyper::Error>(resp)
                        }
                    });
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service_fn(handle_hello))
                        .await;
                }
            }
        });
    }
}

struct StreamChunksBody {
    chunk: Bytes,
    rem: usize,
}

impl hyper::body::Body for StreamChunksBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.rem == 0 {
            std::task::Poll::Ready(None)
        } else {
            self.rem -= 1;
            std::task::Poll::Ready(Some(Ok(Frame::data(self.chunk.clone()))))
        }
    }
}

async fn run_client_pooled(url: &str, conns: usize, reqs: usize, h2c: bool, ca_path: &str) {
    let uri: hyper::Uri = url.parse().unwrap();
    let is_https = uri.scheme_str() == Some("https");
    let host = uri.host().unwrap().to_string();
    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
    let addr = format!("{}:{}", host, port);

    if is_https {
        let cfg = Arc::new(build_tls_client_config(ca_path, &[b"h2", b"http/1.1"]));
        let connector = TlsConnector::from(cfg);
        let mut senders_h2 = Vec::new();
        for _ in 0..conns.min(4).max(1) {
            let tcp = TcpStream::connect(&addr).await.unwrap();
            let _ = tcp.set_nodelay(true);
            let sname = rustls::pki_types::ServerName::try_from(host.clone()).unwrap();
            let tls = connector.connect(sname, tcp).await.unwrap();
            let (sender, conn) = hyper::client::conn::http2::handshake(
                TokioExecutor::new(),
                TokioIo::new(tls),
            )
            .await
            .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            senders_h2.push(sender);
        }

        // Warmup
        for _ in 0..100 {
            let req = Request::builder()
                .uri(url)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = senders_h2[0].clone().send_request(req).await.unwrap();
            let _ = resp.into_body().collect().await.unwrap();
        }

        let per_worker = reqs / conns;
        let t0 = Instant::now();
        let mut handles = Vec::new();
        let lats = Arc::new(tokio::sync::Mutex::new(Vec::with_capacity(reqs)));
        for w in 0..conns {
            let mut s = senders_h2[w % senders_h2.len()].clone();
            let u = url.to_string();
            let lats_c = lats.clone();
            handles.push(tokio::spawn(async move {
                let mut local = Vec::with_capacity(per_worker);
                for _ in 0..per_worker {
                    let wt0 = Instant::now();
                    let req = Request::builder()
                        .uri(&u)
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                    let resp = s.send_request(req).await.unwrap();
                    let _ = resp.into_body().collect().await.unwrap();
                    local.push(wt0.elapsed().as_nanos() as u64);
                }
                lats_c.lock().await.extend(local);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let elapsed = t0.elapsed().as_secs_f64();
        let mut all = lats.lock().await;
        all.sort_unstable();
        let n = all.len();
        let p50 = all[n * 50 / 100] as f64 / 1000.0;
        let p99 = all[n * 99 / 100] as f64 / 1000.0;
        let p999 = all[(n * 999 / 1000).min(n - 1)] as f64 / 1000.0;
        println!(
            "CLIENT_POOLED ok={} err=0 conns={} secs={:.4} rps={:.2} p50_us={:.2} p99_us={:.2} p999_us={:.2}",
            n, conns, elapsed, n as f64 / elapsed, p50, p99, p999
        );
    } else if h2c {
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let (sender, conn) = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(tcp),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        for _ in 0..100 {
            let req = Request::builder()
                .uri(url)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.clone().send_request(req).await.unwrap();
            let _ = resp.into_body().collect().await.unwrap();
        }
        let per_worker = reqs / conns;
        let t0 = Instant::now();
        let mut handles = Vec::new();
        let lats = Arc::new(tokio::sync::Mutex::new(Vec::with_capacity(reqs)));
        for _ in 0..conns {
            let mut s = sender.clone();
            let u = url.to_string();
            let lats_c = lats.clone();
            handles.push(tokio::spawn(async move {
                let mut local = Vec::with_capacity(per_worker);
                for _ in 0..per_worker {
                    let wt0 = Instant::now();
                    let req = Request::builder()
                        .uri(&u)
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                    let resp = s.send_request(req).await.unwrap();
                    let _ = resp.into_body().collect().await.unwrap();
                    local.push(wt0.elapsed().as_nanos() as u64);
                }
                lats_c.lock().await.extend(local);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let elapsed = t0.elapsed().as_secs_f64();
        let mut all = lats.lock().await;
        all.sort_unstable();
        let n = all.len();
        let p50 = all[n * 50 / 100] as f64 / 1000.0;
        let p99 = all[n * 99 / 100] as f64 / 1000.0;
        let p999 = all[(n * 999 / 1000).min(n - 1)] as f64 / 1000.0;
        println!(
            "CLIENT_POOLED ok={} err=0 conns={} secs={:.4} rps={:.2} p50_us={:.2} p99_us={:.2} p999_us={:.2}",
            n, conns, elapsed, n as f64 / elapsed, p50, p99, p999
        );
    } else {
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(conns)
            .build_http();
        for _ in 0..100 {
            let resp = client.get(uri.clone()).await.unwrap();
            let _ = resp.into_body().collect().await.unwrap();
        }
        let per_worker = reqs / conns;
        let t0 = Instant::now();
        let mut handles = Vec::new();
        let lats = Arc::new(tokio::sync::Mutex::new(Vec::with_capacity(reqs)));
        for _ in 0..conns {
            let c = client.clone();
            let u = uri.clone();
            let lats_c = lats.clone();
            handles.push(tokio::spawn(async move {
                let mut local = Vec::with_capacity(per_worker);
                for _ in 0..per_worker {
                    let wt0 = Instant::now();
                    let resp = c.get(u.clone()).await.unwrap();
                    let _ = resp.into_body().collect().await.unwrap();
                    local.push(wt0.elapsed().as_nanos() as u64);
                }
                lats_c.lock().await.extend(local);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let elapsed = t0.elapsed().as_secs_f64();
        let mut all = lats.lock().await;
        all.sort_unstable();
        let n = all.len();
        let p50 = all[n * 50 / 100] as f64 / 1000.0;
        let p99 = all[n * 99 / 100] as f64 / 1000.0;
        let p999 = all[(n * 999 / 1000).min(n - 1)] as f64 / 1000.0;
        println!(
            "CLIENT_POOLED ok={} err=0 conns={} secs={:.4} rps={:.2} p50_us={:.2} p99_us={:.2} p999_us={:.2}",
            n, conns, elapsed, n as f64 / elapsed, p50, p99, p999
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut mode = "server-h1".to_string();
    let mut port: u16 = 0;
    let mut cores: usize = 1;
    let mut cert = String::new();
    let mut key = String::new();
    let mut ca = String::new();
    let mut ready_file = String::new();
    let mut url = String::new();
    let mut conns: usize = 32;
    let mut reqs: usize = 10_000;
    let mut h2c = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--port" => {
                port = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--cores" => {
                cores = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--cert" => {
                cert = args[i + 1].clone();
                i += 2;
            }
            "--key" => {
                key = args[i + 1].clone();
                i += 2;
            }
            "--ca" => {
                ca = args[i + 1].clone();
                i += 2;
            }
            "--ready-file" => {
                ready_file = args[i + 1].clone();
                i += 2;
            }
            "--url" => {
                url = args[i + 1].clone();
                i += 2;
            }
            "--conns" => {
                conns = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--reqs" => {
                reqs = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--h2c" => {
                h2c = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cores.max(1))
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        if mode == "client-pooled" {
            run_client_pooled(&url, conns, reqs, h2c, &ca).await;
        } else {
            run_server(&mode, port, &cert, &key, &ready_file).await;
        }
    });
}
