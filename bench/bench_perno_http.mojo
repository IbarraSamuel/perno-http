"""Comparative `perno-http` server, pooled client & open-loop `HdrLatencyHistogram` benchmark runner.

Build with:
  mojo build --Werror -O3 -I . bench/bench_perno_http.mojo -o /tmp/bench_perno_http

Modes:
  --mode server-h1      [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-h1-tls  [--port 0] [--cores 1] --cert CERT --key KEY [--ready-file PATH]
  --mode server-h2-tls  [--port 0] [--cores 1] --cert CERT --key KEY [--ready-file PATH]
  --mode server-h2c     [--port 0] [--cores 1] [--ready-file PATH]
  --mode server-stream  [--port 0] [--cores 1] [--ready-file PATH]
  --mode client-pooled  --url URL [--conns 32] [--reqs 10000] [--h1-only] [--h2c] [--ca CA_PEM]
  --mode open-loop      --url URL [--rate 10000] [--secs 5] [--conns 32] [--h1-only] [--h2c] [--ca CA_PEM]
"""

from std.atomic import Atomic, Ordering
from std.memory import MutOpaquePointer, MutPointer, Pointer
from std.sys.arg import argv
from std.time import perf_counter_ns, sleep

from perno import (
    Duration,
    FiberIo,
    IoGroup,
    Runtime,
    RuntimeConfig,
    SockAddr,
    StopToken,
    run,
)
from perno.bytes import Bytes
from perno.introspect.metrics import HdrLatencyHistogram
from perno.service import Service
from perno.spi import DefaultProactor, Io, Send
from perno.sys.thread import Thread
from perno_http import (
    Body,
    BodyStream,
    ClientBuilder,
    ClientHandle,
    HeaderId,
    HttpError,
    HttpServer,
    Method,
    Request,
    Response,
    ServerConfig,
    StatusCode,
    Uri,
    http_service_fn,
)
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsVerifyMode,
)


comptime HELLO_BODY: StaticString = "Hello, World!"


@inline(.always)
def _hello_handler(var req: Request) -> Response:
    _ = req^
    return Response(
        status=StatusCode.OK,
        body=Body.from_static(HELLO_BODY),
    )


@fieldwise_init
struct _StreamBenchService(Copyable, Deinitable, Movable, Send, Service):
    comptime Request = Request
    comptime Response = Response
    comptime Error = HttpError

    var chunk_template: Bytes

    def __init__(out self):
        var raw = List[UInt8](length=16384, fill=UInt8(ord("A")))
        self.chunk_template = Bytes.copy_from(Span(raw))

    def call[
        I: Io
    ](
        mut self, mut io: I, var req: Request, tok: StopToken
    ) raises HttpError -> Response:
        _ = io
        _ = tok
        _ = req^
        var chunks = List[Bytes](capacity=4)
        for _ in range(4):
            chunks.append(self.chunk_template.copy())
        return Response(
            status=StatusCode.OK,
            body=Body.stream(BodyStream.from_chunks(chunks^)),
        )


struct _ReadyWatchArgs(not Movable):
    var ready_flag: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin]
    var bound_addr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin]
    var ready_file: String

    def __init__(
        out self,
        ready_flag: MutPointer[Atomic[UInt8], MutUnsafeUntrackedOrigin],
        bound_addr: MutPointer[SockAddr, MutUnsafeUntrackedOrigin],
        ready_file: String,
    ):
        self.ready_flag = ready_flag
        self.bound_addr = bound_addr
        self.ready_file = ready_file


def _ready_watcher_entry(
    opaque: MutOpaquePointer[MutUnsafeUntrackedOrigin],
) -> MutOpaquePointer[MutUnsafeUntrackedOrigin]:
    var arg = opaque.unsafe_bitcast[_ReadyWatchArgs]()
    while arg[].ready_flag[].load[ordering=Ordering.acquire]() == 0:
        sleep(0.002)
    var port = arg[].bound_addr[].port()
    if arg[].ready_file.byte_length() > 0:
        try:
            with open(arg[].ready_file, "w") as f:
                f.write(String(port))
        except:
            pass
    print("READY", port)
    return MutOpaquePointer[MutUnsafeUntrackedOrigin].unsafe_dangling()


def _parse_int(s: String, default_val: Int) -> Int:
    try:
        return Int(s)
    except:
        return default_val


def _read_pem_file(path: String) raises -> String:
    with open(path, "r") as f:
        return f.read()


def _run_server_mode(
    mode: String,
    port: Int,
    cores: Int,
    cert_path: String,
    key_path: String,
    ready_file: String,
) raises:
    var cfg = ServerConfig()
    cfg.reuse_port = True
    cfg.backlog = 4096

    if mode == "server-h1":
        cfg.enable_h1 = True
        cfg.enable_h2 = False
        cfg.enable_h2c_prior_knowledge = False
    elif mode == "server-h2c":
        cfg.enable_h1 = False
        cfg.enable_h2 = True
        cfg.enable_h2c_prior_knowledge = True
    elif mode == "server-h1-tls" or mode == "server-h2-tls":
        if cert_path.byte_length() == 0 or key_path.byte_length() == 0:
            raise Error("--cert and --key are required for TLS server modes")
        var cert_pem = _read_pem_file(cert_path)
        var key_pem = _read_pem_file(key_path)
        var alpn = List[String]()
        if mode == "server-h2-tls":
            alpn.append(String("h2"))
            cfg.enable_h1 = False
            cfg.enable_h2 = True
        else:
            alpn.append(String("http/1.1"))
            cfg.enable_h1 = True
            cfg.enable_h2 = False
        var tls_cfg = TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            tls13_ciphersuites=String("TLS_AES_128_GCM_SHA256"),
            alpn_protocols=alpn^,
        )
        var acceptor = TlsAcceptor(
            TlsServerConfig(
                CertKeyPair.from_pem_bytes(
                    cert_pem.as_bytes(), key_pem.as_bytes()
                ),
                tls_config=tls_cfg^,
            )
        )
        cfg.tls_acceptor = Optional(acceptor^)
    elif mode == "server-stream":
        cfg.enable_h1 = True
        cfg.enable_h2 = True
        cfg.enable_h2c_prior_knowledge = True
    else:
        raise Error(String("unknown server mode: ", mode))

    var n_cores = cores if cores >= 1 else 1
    with Runtime[DefaultProactor](
        RuntimeConfig(
            num_p_shards=n_cores,
            enable_heartbeat=False,
            enable_signal_handler=True,
        )
    ) as rt:
        var srv = HttpServer(cfg^)
        var bound_addr = SockAddr()
        var ready = Atomic[UInt8](0)
        var watch_arg = _ReadyWatchArgs(
            Pointer(to=ready).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=bound_addr).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
            ready_file,
        )
        var th = Thread.spawn(
            _ready_watcher_entry,
            Pointer(to=watch_arg)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        var bind_addr = SockAddr.loopback(UInt16(port))
        if mode == "server-stream":
            srv.serve_all_shards(
                rt[],
                bind_addr,
                _StreamBenchService(),
                on_bound=Optional(
                    Pointer(to=bound_addr).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
                ready_flag=Optional(
                    Pointer(to=ready).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
            )
        else:
            srv.serve_all_shards(
                rt[],
                bind_addr,
                http_service_fn(_hello_handler),
                on_bound=Optional(
                    Pointer(to=bound_addr).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
                ready_flag=Optional(
                    Pointer(to=ready).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ]()
                ),
            )
        _ = th.join()
        _ = th^
        _ = watch_arg^
        _ = ready
        _ = bound_addr


def _build_client_config(
    h1_only: Bool, h2c: Bool, ca_path: String
) raises -> ClientBuilder:
    var b = (
        ClientBuilder()
        .connect_timeout(Duration.secs(10))
        .request_timeout(Optional(Duration.secs(10)))
        .max_idle_per_host(128)
        .max_total_conns(512)
    )
    if h1_only:
        b = b^.http1_only()
    elif h2c:
        b = b^.http2_prior_knowledge()

    if ca_path.byte_length() > 0:
        var ca_pem = _read_pem_file(ca_path)
        var roots = RootCertStore.empty()
        _ = roots.add_pem_bytes(ca_pem.as_bytes())
        var alpn = List[String]()
        if not h1_only:
            alpn.append(String("h2"))
        if not h2c:
            alpn.append(String("http/1.1"))
        var tls_cfg = TlsConfig(
            preset=TlsProtocolPreset.TLS_1_3_ONLY,
            tls13_ciphersuites=String("TLS_AES_128_GCM_SHA256"),
            alpn_protocols=alpn^,
        )
        var tc = TlsConnector(
            TlsClientConfig(
                verify_mode=TlsVerifyMode.FULL,
                root_store=Optional(roots^),
                tls_config=tls_cfg^,
            )
        )
        b = b^.tls_connector(tc^)
    return b^


struct _ClientWorkerArg(Deinitable, Movable):
    var cli_ptr: MutPointer[
        ClientHandle[MutUnsafeUntrackedOrigin], MutUnsafeUntrackedOrigin
    ]
    var hist_ptr: MutPointer[HdrLatencyHistogram, MutUnsafeUntrackedOrigin]
    var uri: Uri
    var iters: Int
    var ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        cli_ptr: MutPointer[
            ClientHandle[MutUnsafeUntrackedOrigin], MutUnsafeUntrackedOrigin
        ],
        hist_ptr: MutPointer[HdrLatencyHistogram, MutUnsafeUntrackedOrigin],
        uri: Uri,
        iters: Int,
        ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
        err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.cli_ptr = cli_ptr
        self.hist_ptr = hist_ptr
        self.uri = uri.copy()
        self.iters = iters
        self.ok_ptr = ok_ptr
        self.err_ptr = err_ptr


def _client_worker(
    mut io: FiberIo[DefaultProactor], var arg: _ClientWorkerArg
) raises:
    var cptr = arg.cli_ptr
    var hptr = arg.hist_ptr
    var uri = arg.uri.copy()
    var okp = arg.ok_ptr
    var errp = arg.err_ptr
    for _ in range(arg.iters):
        var t0 = UInt64(perf_counter_ns())
        try:
            var req = Request(method=Method.GET, uri=uri.copy())
            var resp = cptr[].send(io, req^)
            _ = resp.take_body().collect(io)
            var t1 = UInt64(perf_counter_ns())
            hptr[].record_ns(t1 - t0)
            okp[] += 1
        except:
            errp[] += 1


def _run_client_pooled(
    url: String,
    conns: Int,
    reqs: Int,
    h1_only: Bool,
    h2c: Bool,
    ca_path: String,
) raises:
    var cfg = _build_client_config(h1_only, h2c, ca_path).build()
    var target = Uri.parse(Bytes.copy_from(url.as_bytes()))
    var n_conns = conns if conns >= 1 else 1
    var total_reqs = reqs if reqs >= n_conns else n_conns
    var per_conn = total_reqs // n_conns

    def _entry(
        mut io: FiberIo[DefaultProactor],
    ) raises {imm cfg, imm target, imm n_conns, imm per_conn} -> Bool:
        var client = cfg.build_local(io)
        with client^.closing(io) as cli:
            var cli_ptr = (
                Pointer(to=cli)
                .unsafe_bitcast[ClientHandle[MutUnsafeUntrackedOrigin]]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            )
            # Warmup
            for _ in range(100):
                var wreq = Request(method=Method.GET, uri=target.copy())
                var wr = cli.send(io, wreq^)
                _ = wr.take_body().collect(io)

            var hists = List[HdrLatencyHistogram](capacity=n_conns)
            var ok_counts = List[Int](length=n_conns, fill=0)
            var err_counts = List[Int](length=n_conns, fill=0)
            for _ in range(n_conns):
                hists.append(HdrLatencyHistogram())

            var grp = IoGroup.for_io(io)
            var t0 = UInt64(perf_counter_ns())
            for i in range(n_conns):
                var hp = Pointer(to=hists[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                var op = Pointer(to=ok_counts[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                var ep = Pointer(to=err_counts[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                grp.spawn(
                    io,
                    _ClientWorkerArg(cli_ptr, hp, target, per_conn, op, ep),
                    _client_worker,
                    usable_stack_bytes=256 * 1024,
                )
            grp^.wait_all_raising(io)
            var t1 = UInt64(perf_counter_ns())

            var merged = HdrLatencyHistogram()
            var ok_tot = 0
            var err_tot = 0
            for i in range(n_conns):
                merged.merge(hists[i])
                ok_tot += ok_counts[i]
                err_tot += err_counts[i]

            var secs = Float64(t1 - t0) / 1e9
            var rps = Float64(ok_tot) / secs
            print(
                "CLIENT_POOLED ok=",
                ok_tot,
                " err=",
                err_tot,
                " conns=",
                n_conns,
                " secs=",
                secs,
                " rps=",
                rps,
                " p50_us=",
                Float64(merged.percentile_ns(50.0)) / 1000.0,
                " p99_us=",
                Float64(merged.percentile_ns(99.0)) / 1000.0,
                " p999_us=",
                Float64(merged.percentile_ns(99.9)) / 1000.0,
            )
        return True

    _ = run(_entry)


struct _OpenLoopArg(Deinitable, Movable):
    var cli_ptr: MutPointer[
        ClientHandle[MutUnsafeUntrackedOrigin], MutUnsafeUntrackedOrigin
    ]
    var hist_ptr: MutPointer[HdrLatencyHistogram, MutUnsafeUntrackedOrigin]
    var uri: Uri
    var start_ns: UInt64
    var interval_ns: UInt64
    var n_workers: Int
    var worker_idx: Int
    var total_reqs: Int
    var ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]
    var err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin]

    def __init__(
        out self,
        cli_ptr: MutPointer[
            ClientHandle[MutUnsafeUntrackedOrigin], MutUnsafeUntrackedOrigin
        ],
        hist_ptr: MutPointer[HdrLatencyHistogram, MutUnsafeUntrackedOrigin],
        uri: Uri,
        start_ns: UInt64,
        interval_ns: UInt64,
        n_workers: Int,
        worker_idx: Int,
        total_reqs: Int,
        ok_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
        err_ptr: MutPointer[Int, MutUnsafeUntrackedOrigin],
    ):
        self.cli_ptr = cli_ptr
        self.hist_ptr = hist_ptr
        self.uri = uri.copy()
        self.start_ns = start_ns
        self.interval_ns = interval_ns
        self.n_workers = n_workers
        self.worker_idx = worker_idx
        self.total_reqs = total_reqs
        self.ok_ptr = ok_ptr
        self.err_ptr = err_ptr


def _open_loop_worker(
    mut io: FiberIo[DefaultProactor], var arg: _OpenLoopArg
) raises:
    var cptr = arg.cli_ptr
    var hptr = arg.hist_ptr
    var uri = arg.uri.copy()
    var okp = arg.ok_ptr
    var errp = arg.err_ptr
    var idx = arg.worker_idx
    while idx < arg.total_reqs:
        var sched_ns = arg.start_ns + UInt64(idx) * arg.interval_ns
        var now_ns = UInt64(perf_counter_ns())
        if sched_ns > now_ns:
            io.sleep(Duration.ns(sched_ns - now_ns))
        try:
            var req = Request(method=Method.GET, uri=uri.copy())
            var resp = cptr[].send(io, req^)
            _ = resp.take_body().collect(io)
            var done_ns = UInt64(perf_counter_ns())
            hptr[].record_open_loop(sched_ns, done_ns)
            okp[] += 1
        except:
            errp[] += 1
        idx += arg.n_workers


def _run_open_loop(
    url: String,
    rate: Int,
    secs: Int,
    conns: Int,
    h1_only: Bool,
    h2c: Bool,
    ca_path: String,
) raises:
    var cfg = _build_client_config(h1_only, h2c, ca_path).build()
    var target = Uri.parse(Bytes.copy_from(url.as_bytes()))
    var target_rate = rate if rate >= 1 else 1000
    var dur_secs = secs if secs >= 1 else 5
    var n_conns = conns if conns >= 1 else 16
    var total_reqs = target_rate * dur_secs
    var interval_ns = UInt64(1_000_000_000 // target_rate)

    def _entry(
        mut io: FiberIo[DefaultProactor],
    ) raises {
        imm cfg,
        imm target,
        imm n_conns,
        imm total_reqs,
        imm interval_ns,
        imm target_rate,
    } -> Bool:
        var client = cfg.build_local(io)
        with client^.closing(io) as cli:
            var cli_ptr = (
                Pointer(to=cli)
                .unsafe_bitcast[ClientHandle[MutUnsafeUntrackedOrigin]]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            )
            # Warmup connections
            for _ in range(n_conns * 2):
                var wreq = Request(method=Method.GET, uri=target.copy())
                var wr = cli.send(io, wreq^)
                _ = wr.take_body().collect(io)

            var hists = List[HdrLatencyHistogram](capacity=n_conns)
            var ok_counts = List[Int](length=n_conns, fill=0)
            var err_counts = List[Int](length=n_conns, fill=0)
            for _ in range(n_conns):
                hists.append(HdrLatencyHistogram())

            var grp = IoGroup.for_io(io)
            var start_ns = UInt64(perf_counter_ns()) + UInt64(10_000_000)
            for i in range(n_conns):
                var hp = Pointer(to=hists[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                var op = Pointer(to=ok_counts[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                var ep = Pointer(to=err_counts[i]).unsafe_origin_cast[
                    MutUnsafeUntrackedOrigin
                ]()
                grp.spawn(
                    io,
                    _OpenLoopArg(
                        cli_ptr,
                        hp,
                        target,
                        start_ns,
                        interval_ns,
                        n_conns,
                        i,
                        total_reqs,
                        op,
                        ep,
                    ),
                    _open_loop_worker,
                    usable_stack_bytes=256 * 1024,
                )
            grp^.wait_all_raising(io)
            var end_ns = UInt64(perf_counter_ns())

            var merged = HdrLatencyHistogram()
            var ok_tot = 0
            var err_tot = 0
            for i in range(n_conns):
                merged.merge(hists[i])
                ok_tot += ok_counts[i]
                err_tot += err_counts[i]

            var elapsed_s = Float64(end_ns - start_ns) / 1e9
            var achieved_rps = Float64(ok_tot) / elapsed_s
            print(
                "OPEN_LOOP target_rps=",
                target_rate,
                " achieved_rps=",
                achieved_rps,
                " ok=",
                ok_tot,
                " err=",
                err_tot,
                " p50_us=",
                Float64(merged.percentile_ns(50.0)) / 1000.0,
                " p99_us=",
                Float64(merged.percentile_ns(99.0)) / 1000.0,
                " p999_us=",
                Float64(merged.percentile_ns(99.9)) / 1000.0,
            )
        return True

    _ = run(_entry)


def main() raises:
    var args = argv()
    var mode = String("server-h1")
    var port = 0
    var cores = 1
    var cert_path = String("")
    var key_path = String("")
    var ca_path = String("")
    var ready_file = String("")
    var url = String("")
    var conns = 32
    var reqs = 10000
    var rate = 10000
    var secs = 5
    var h1_only = False
    var h2c = False

    var i = 1
    while i < len(args):
        var a = String(args[i])
        if a == "--mode" and i + 1 < len(args):
            mode = String(args[i + 1])
            i += 2
        elif a == "--port" and i + 1 < len(args):
            port = _parse_int(String(args[i + 1]), 0)
            i += 2
        elif a == "--cores" and i + 1 < len(args):
            cores = _parse_int(String(args[i + 1]), 1)
            i += 2
        elif a == "--cert" and i + 1 < len(args):
            cert_path = String(args[i + 1])
            i += 2
        elif a == "--key" and i + 1 < len(args):
            key_path = String(args[i + 1])
            i += 2
        elif a == "--ca" and i + 1 < len(args):
            ca_path = String(args[i + 1])
            i += 2
        elif a == "--ready-file" and i + 1 < len(args):
            ready_file = String(args[i + 1])
            i += 2
        elif a == "--url" and i + 1 < len(args):
            url = String(args[i + 1])
            i += 2
        elif a == "--conns" and i + 1 < len(args):
            conns = _parse_int(String(args[i + 1]), 32)
            i += 2
        elif a == "--reqs" and i + 1 < len(args):
            reqs = _parse_int(String(args[i + 1]), 10000)
            i += 2
        elif a == "--rate" and i + 1 < len(args):
            rate = _parse_int(String(args[i + 1]), 10000)
            i += 2
        elif a == "--secs" and i + 1 < len(args):
            secs = _parse_int(String(args[i + 1]), 5)
            i += 2
        elif a == "--h1-only":
            h1_only = True
            i += 1
        elif a == "--h2c":
            h2c = True
            i += 1
        else:
            i += 1

    if mode == "client-pooled":
        _run_client_pooled(url, conns, reqs, h1_only, h2c, ca_path)
    elif mode == "open-loop":
        _run_open_loop(url, rate, secs, conns, h1_only, h2c, ca_path)
    else:
        _run_server_mode(mode, port, cores, cert_path, key_path, ready_file)
