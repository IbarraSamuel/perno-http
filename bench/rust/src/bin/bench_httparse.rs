use std::hint::black_box;
use std::time::Instant;

const SHORT_GET_REQ: &[u8] = b"GET /hello/world?id=42 HTTP/1.1\r\n\
Host: api.example.com\r\n\
User-Agent: perno-bench/1.0\r\n\
Accept: application/json\r\n\
\r\n";

const FULL_GET_REQ: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\n\
Host: www.kittyhell.com\r\n\
User-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\n\
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
Accept-Language: ja,en-us;q=0.7,en;q=0.3\r\n\
Accept-Encoding: gzip,deflate\r\n\
Accept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\n\
Keep-Alive: 115\r\n\
Connection: keep-alive\r\n\
Cookie: wp_test_cookie=WP+Cookie+check; session_id=0123456789abcdef0123456789abcdef\r\n\
\r\n";

fn bench_parse(label: &str, payload: &[u8], warmup: usize, iters: usize) {
    for _ in 0..warmup {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        let res = req.parse(black_box(payload)).unwrap();
        black_box(res);
    }

    let t0 = Instant::now();
    for _ in 0..iters {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        let res = req.parse(black_box(payload)).unwrap();
        black_box(res);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let total_bytes = (payload.len() as f64) * (iters as f64);
    let gbps = total_bytes / (elapsed * 1e9);
    let mrps = (iters as f64 / elapsed) / 1e6;
    let ns_per_req = (elapsed * 1e9) / (iters as f64);
    println!(
        "PARSER_BENCH {} bytes={} iters={} elapsed_s={:.6} ns_per_req={:.2} m_reqs_s={:.4} gbps={:.4}",
        label, payload.len(), iters, elapsed, ns_per_req, mrps, gbps
    );
}

fn bench_pipelined_16(warmup: usize, iters: usize) {
    let mut batch = Vec::with_capacity(SHORT_GET_REQ.len() * 16);
    for _ in 0..16 {
        batch.extend_from_slice(SHORT_GET_REQ);
    }

    for _ in 0..warmup {
        let mut slice = black_box(batch.as_slice());
        for _ in 0..16 {
            let mut headers = [httparse::EMPTY_HEADER; 16];
            let mut req = httparse::Request::new(&mut headers);
            if let httparse::Status::Complete(n) = req.parse(slice).unwrap() {
                slice = &slice[n..];
            }
        }
        black_box(slice);
    }

    let t0 = Instant::now();
    for _ in 0..iters {
        let mut slice = black_box(batch.as_slice());
        for _ in 0..16 {
            let mut headers = [httparse::EMPTY_HEADER; 16];
            let mut req = httparse::Request::new(&mut headers);
            if let httparse::Status::Complete(n) = req.parse(slice).unwrap() {
                slice = &slice[n..];
            }
        }
        black_box(slice);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let total_bytes = (batch.len() as f64) * (iters as f64);
    let gbps = total_bytes / (elapsed * 1e9);
    let mrps = (iters as f64 / elapsed) / 1e6;
    let ns_per_req = (elapsed * 1e9) / (iters as f64);
    println!(
        "PARSER_BENCH httparse_pipelined_16x bytes={} iters={} elapsed_s={:.6} ns_per_req={:.2} m_reqs_s={:.4} gbps={:.4}",
        batch.len(), iters, elapsed, ns_per_req, mrps, gbps
    );
}

fn main() {
    bench_parse("httparse_short_get", SHORT_GET_REQ, 10_000, 1_000_000);
    bench_parse("httparse_full_10hdr_get", FULL_GET_REQ, 10_000, 500_000);
    bench_pipelined_16(2_000, 100_000);
}
