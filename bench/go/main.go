package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/valyala/fasthttp"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

var helloBytes = []byte("Hello, World!")
var streamChunk = make([]byte, 16384)

func init() {
	for i := range streamChunk {
		streamChunk[i] = 'A'
	}
}

func loadServerTLS(certFile, keyFile string, nextProtos []string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   nextProtos,
	}, nil
}

func loadClientTLS(caFile string, nextProtos []string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if caFile != "" {
		pemData, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("failed parsing CA PEM")
		}
	}
	return &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: nextProtos,
	}, nil
}

func writeReady(readyFile string, port int) {
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte(fmt.Sprintf("%d", port)), 0644)
	}
	fmt.Printf("READY %d\n", port)
}

func runFasthttpServer(mode string, port int, cert, key, readyFile string) {
	handler := func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetContentType("text/plain; charset=utf-8")
		_, _ = ctx.Write(helloBytes)
	}
	if mode == "fasthttp-stream" {
		handler = func(ctx *fasthttp.RequestCtx) {
			ctx.SetStatusCode(fasthttp.StatusOK)
			for i := 0; i < 4; i++ {
				_, _ = ctx.Write(streamChunk)
			}
		}
	}

	srv := &fasthttp.Server{
		Handler: handler,
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		log.Fatal(err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	if mode == "fasthttp-h1-tls" {
		tlsCfg, err := loadServerTLS(cert, key, []string{"http/1.1"})
		if err != nil {
			log.Fatal(err)
		}
		ln = tls.NewListener(ln, tlsCfg)
	}
	writeReady(readyFile, actualPort)
	log.Fatal(srv.Serve(ln))
}

func runNetHttpServer(mode string, port int, cert, key, readyFile string) {
	mux := http.NewServeMux()
	if mode == "nethttp-stream" {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			for i := 0; i < 4; i++ {
				_, _ = w.Write(streamChunk)
			}
		})
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "13")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(helloBytes)
		})
	}

	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		log.Fatal(err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port

	srv := &http.Server{
		Handler: mux,
	}

	if mode == "nethttp-h1-tls" {
		tlsCfg, err := loadServerTLS(cert, key, []string{"http/1.1"})
		if err != nil {
			log.Fatal(err)
		}
		srv.TLSConfig = tlsCfg
		srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
		ln = tls.NewListener(ln, tlsCfg)
	} else if mode == "nethttp-h2-tls" {
		tlsCfg, err := loadServerTLS(cert, key, []string{"h2"})
		if err != nil {
			log.Fatal(err)
		}
		srv.TLSConfig = tlsCfg
		_ = http2.ConfigureServer(srv, &http2.Server{})
		ln = tls.NewListener(ln, tlsCfg)
	} else if mode == "nethttp-h2c" {
		h2s := &http2.Server{}
		srv.Handler = h2c.NewHandler(mux, h2s)
	} else if mode == "nethttp-h1" {
		srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}

	writeReady(readyFile, actualPort)
	log.Fatal(srv.Serve(ln))
}

func printClientStats(ok, errCnt, conns int, elapsed float64, lats []uint64) {
	sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
	n := len(lats)
	var p50, p99, p999 float64
	if n > 0 {
		p50 = float64(lats[n*50/100]) / 1000.0
		p99 = float64(lats[n*99/100]) / 1000.0
		idx999 := n * 999 / 1000
		if idx999 >= n {
			idx999 = n - 1
		}
		p999 = float64(lats[idx999]) / 1000.0
	}
	fmt.Printf("CLIENT_POOLED ok=%d err=%d conns=%d secs=%.4f rps=%.2f p50_us=%.2f p99_us=%.2f p999_us=%.2f\n",
		ok, errCnt, conns, elapsed, float64(ok)/elapsed, p50, p99, p999)
}

func runFasthttpClient(url string, conns, reqs int, caFile string) {
	var tlsCfg *tls.Config
	if caFile != "" {
		var err error
		tlsCfg, err = loadClientTLS(caFile, []string{"http/1.1"})
		if err != nil {
			log.Fatal(err)
		}
	}
	client := &fasthttp.Client{
		MaxConnsPerHost: conns * 2,
		TLSConfig:       tlsCfg,
	}

	for i := 0; i < 100; i++ {
		_, _, _ = client.Get(nil, url)
	}

	perWorker := reqs / conns
	var wg sync.WaitGroup
	var mu sync.Mutex
	allLats := make([]uint64, 0, reqs)
	okTot := 0
	errTot := 0

	t0 := time.Now()
	for w := 0; w < conns; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]uint64, 0, perWorker)
			var req fasthttp.Request
			var resp fasthttp.Response
			req.SetRequestURI(url)
			ok := 0
			errs := 0
			for i := 0; i < perWorker; i++ {
				wt0 := time.Now()
				if err := client.Do(&req, &resp); err != nil {
					errs++
				} else {
					ok++
					local = append(local, uint64(time.Since(wt0).Nanoseconds()))
				}
			}
			mu.Lock()
			allLats = append(allLats, local...)
			okTot += ok
			errTot += errs
			mu.Unlock()
		}()
	}
	wg.Wait()
	elapsed := time.Since(t0).Seconds()
	printClientStats(okTot, errTot, conns, elapsed, allLats)
}

func runNetHttpClient(url string, conns, reqs int, h2cMode bool, caFile string) {
	var transport http.RoundTripper
	if h2cMode {
		transport = &http2.Transport{
			AllowHTTP: true,
			DialTLS: func(network, addr string, _ *tls.Config) (net.Conn, error) {
				return net.Dial(network, addr)
			},
		}
	} else {
		var tlsCfg *tls.Config
		if caFile != "" {
			var err error
			tlsCfg, err = loadClientTLS(caFile, []string{"h2", "http/1.1"})
			if err != nil {
				log.Fatal(err)
			}
		}
		tr := &http.Transport{
			MaxIdleConns:        conns * 2,
			MaxIdleConnsPerHost: conns * 2,
			TLSClientConfig:     tlsCfg,
			ForceAttemptHTTP2:   true,
		}
		transport = tr
	}

	client := &http.Client{Transport: transport}
	for i := 0; i < 100; i++ {
		resp, err := client.Get(url)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}

	perWorker := reqs / conns
	var wg sync.WaitGroup
	var mu sync.Mutex
	allLats := make([]uint64, 0, reqs)
	okTot := 0
	errTot := 0

	t0 := time.Now()
	for w := 0; w < conns; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]uint64, 0, perWorker)
			ok := 0
			errs := 0
			for i := 0; i < perWorker; i++ {
				wt0 := time.Now()
				resp, err := client.Get(url)
				if err != nil {
					errs++
				} else {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					ok++
					local = append(local, uint64(time.Since(wt0).Nanoseconds()))
				}
			}
			mu.Lock()
			allLats = append(allLats, local...)
			okTot += ok
			errTot += errs
			mu.Unlock()
		}()
	}
	wg.Wait()
	elapsed := time.Since(t0).Seconds()
	printClientStats(okTot, errTot, conns, elapsed, allLats)
}

func main() {
	mode := flag.String("mode", "fasthttp-h1", "mode")
	port := flag.Int("port", 0, "port")
	cores := flag.Int("cores", 1, "GOMAXPROCS")
	cert := flag.String("cert", "", "cert pem")
	key := flag.String("key", "", "key pem")
	ca := flag.String("ca", "", "ca pem")
	readyFile := flag.String("ready-file", "", "ready file")
	url := flag.String("url", "", "target url")
	conns := flag.Int("conns", 32, "connections")
	reqs := flag.Int("reqs", 10000, "requests")
	h2cMode := flag.Bool("h2c", false, "h2c")
	flag.Parse()

	if *cores > 0 {
		runtime.GOMAXPROCS(*cores)
	}

	switch *mode {
	case "fasthttp-h1", "fasthttp-h1-tls", "fasthttp-stream":
		runFasthttpServer(*mode, *port, *cert, *key, *readyFile)
	case "nethttp-h1", "nethttp-h1-tls", "nethttp-h2-tls", "nethttp-h2c", "nethttp-stream":
		runNetHttpServer(*mode, *port, *cert, *key, *readyFile)
	case "fasthttp-client":
		runFasthttpClient(*url, *conns, *reqs, *ca)
	case "nethttp-client":
		runNetHttpClient(*url, *conns, *reqs, *h2cMode, *ca)
	default:
		log.Fatalf("unknown mode: %s", *mode)
	}
}
