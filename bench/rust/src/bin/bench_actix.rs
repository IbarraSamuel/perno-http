use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use std::time::SystemTime;

use actix_web::{web, App, HttpResponse, HttpServer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

static HELLO_STR: &str = "Hello, World!";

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

async fn hello() -> HttpResponse {
    let date_val = httpdate::fmt_http_date(SystemTime::now());
    HttpResponse::Ok()
        .insert_header(("Date", date_val))
        .insert_header(("Content-Length", "13"))
        .body(HELLO_STR)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut mode = "server-h1".to_string();
    let mut port: u16 = 0;
    let mut cores: usize = 1;
    let mut cert = String::new();
    let mut key = String::new();
    let mut ready_file = String::new();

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
            "--ready-file" => {
                ready_file = args[i + 1].clone();
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    let server = HttpServer::new(|| App::new().default_service(web::to(hello))).workers(cores.max(1));

    if mode == "server-h1-tls" || mode == "server-h2-tls" {
        let certs = load_certs(&cert);
        let pkey = load_key(&key);
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites =
            vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(certs, pkey)
            .expect("cert+key");
        cfg.alpn_protocols = if mode == "server-h2-tls" {
            vec![b"h2".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };

        let bound = server.bind_rustls_0_23(format!("127.0.0.1:{}", port), cfg)?;
        let actual_port = bound.addrs()[0].port();
        if !ready_file.is_empty() {
            std::fs::write(&ready_file, format!("{}", actual_port)).ok();
        }
        println!("READY {}", actual_port);
        bound.run().await
    } else {
        let bound = server.bind(format!("127.0.0.1:{}", port))?;
        let actual_port = bound.addrs()[0].port();
        if !ready_file.is_empty() {
            std::fs::write(&ready_file, format!("{}", actual_port)).ok();
        }
        println!("READY {}", actual_port);
        bound.run().await
    }
}
