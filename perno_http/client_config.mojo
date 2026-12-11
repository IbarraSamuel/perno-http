"""Client configuration and fluent builder for `HttpClient`.

Provides `Send + Copyable` `ClientConfig` and `ClientBuilder` so applications
can build configuration once at startup, copy it across worker shards, and call
`config.build_local(io)` to instantiate shard-local `HttpClient` instances with
`SessionCacheMode.SHARD_LOCAL` TLS session caching.

Re-exports `RedirectPolicy`, `PoolConfig`, and `TimeoutConfig` from
`perno_http.client_pool`.
"""

from perno import Duration, SockAddr
from perno.spi import AsyncDnsResolver, Io, Send
from perno_http.client import HttpClient
from perno_http.client_pool import (
    ClientPool,
    PoolConfig,
    RedirectPolicy,
    TimeoutConfig,
)
from perno_http.cookie_jar import CookieJar, CookieJarConfig
from perno_http.error import HttpError, HttpErrorCode
from perno_http.server_config import H2SettingsConfig, LimitsConfig
from perno_tls import (
    SessionCacheConfig,
    SessionCacheMode,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
)


def _build_default_tls_connector(
    enable_h1: Bool, enable_h2: Bool
) raises HttpError -> TlsConnector:
    var alpn = List[String]()
    if enable_h2:
        alpn.append(String("h2"))
    if enable_h1:
        alpn.append(String("http/1.1"))
    var tls_cfg = TlsConfig(alpn_protocols=alpn^)
    var client_cfg = TlsClientConfig(
        tls_config=tls_cfg^,
        session_cache=SessionCacheConfig(mode=SessionCacheMode.SHARD_LOCAL),
    )
    try:
        return TlsConnector(client_cfg^)
    except err:
        raise HttpError.from_tls_error(
            err, "failed building default shard-local TlsConnector"
        )


struct ClientConfig(Copyable, Defaultable, Movable, Send):
    """Sendable, copyable configuration used to construct shard-local `HttpClient` instances.
    """

    var tls_connector: Optional[TlsConnector]
    var tls_disabled: Bool
    var connect_timeout: Duration
    var request_timeout: Optional[Duration]
    var pool_idle_timeout: Duration
    var max_conn_lifetime: Optional[Duration]
    var max_idle_per_host: Int
    var max_total_conns: Int
    var redirect_policy: RedirectPolicy
    var enable_h1: Bool
    var enable_h2: Bool
    var h2_prior_knowledge: Bool
    var max_unread_body_drain_bytes: Int
    var dns_nameserver: Optional[SockAddr]
    var h2_settings: H2SettingsConfig
    var h1_limits: LimitsConfig
    var cookie_jar_config: Optional[CookieJarConfig]

    def __init__(out self):
        self.tls_connector = None
        self.tls_disabled = False
        self.connect_timeout = Duration.secs(10)
        self.request_timeout = Optional(Duration.secs(30))
        self.pool_idle_timeout = Duration.secs(90)
        self.max_conn_lifetime = None
        self.max_idle_per_host = 32
        self.max_total_conns = 256
        self.redirect_policy = RedirectPolicy.NONE
        self.enable_h1 = True
        self.enable_h2 = True
        self.h2_prior_knowledge = False
        self.max_unread_body_drain_bytes = 65536
        self.dns_nameserver = None
        self.h2_settings = H2SettingsConfig()
        self.h1_limits = LimitsConfig()
        self.cookie_jar_config = None

    @staticmethod
    @inline(.always)
    def builder() -> ClientBuilder:
        return ClientBuilder()

    def validate(self) raises HttpError:
        if not self.enable_h1 and not self.enable_h2:
            raise HttpError.simple(
                HttpErrorCode.INVALID_CONFIG,
                "ClientConfig requires at least one of enable_h1 or enable_h2",
            )
        if self.max_idle_per_host < 0:
            raise HttpError.simple(
                HttpErrorCode.INVALID_CONFIG,
                "max_idle_per_host must be non-negative",
            )
        if self.max_total_conns < 1:
            raise HttpError.simple(
                HttpErrorCode.INVALID_CONFIG,
                "max_total_conns must be at least 1",
            )
        if self.max_unread_body_drain_bytes < 0:
            raise HttpError.simple(
                HttpErrorCode.INVALID_CONFIG,
                "max_unread_body_drain_bytes must be non-negative",
            )
        if (
            self.redirect_policy.is_follow()
            and self.redirect_policy.max_redirects < 0
        ):
            raise HttpError.simple(
                HttpErrorCode.INVALID_CONFIG,
                "redirect_policy.max_redirects must be non-negative",
            )

    @inline(.always)
    def pool_config(self) -> PoolConfig:
        return PoolConfig(
            max_idle_per_host=self.max_idle_per_host,
            max_total_conns=self.max_total_conns,
            pool_idle_timeout=self.pool_idle_timeout,
            max_conn_lifetime=self.max_conn_lifetime,
            max_unread_body_drain_bytes=self.max_unread_body_drain_bytes,
            enable_h1=self.enable_h1,
            enable_h2=self.enable_h2,
            h2_prior_knowledge=self.h2_prior_knowledge,
        )

    @inline(.always)
    def timeout_config(self) -> TimeoutConfig:
        return TimeoutConfig(
            connect_timeout=self.connect_timeout,
            request_timeout=self.request_timeout,
            pool_idle_timeout=self.pool_idle_timeout,
            max_conn_lifetime=self.max_conn_lifetime,
        )

    def build_local[I: Io](self, mut io: I) raises HttpError -> HttpClient:
        """Builds a shard-local `HttpClient` bound to the current shard/proactor.

        Clones any configured `TlsConnector` via `.with_shard_local_cache()`, or
        constructs a default `TlsConnector` with `SessionCacheMode.SHARD_LOCAL`
        and ALPN matching `enable_h2` / `enable_h1`.
        """
        _ = io
        self.validate()

        var shard_tls: Optional[TlsConnector]
        if self.tls_disabled:
            shard_tls = None
        elif case .some(ref tc) = self.tls_connector:
            try:
                shard_tls = Optional(tc.with_shard_local_cache())
            except err:
                raise HttpError.from_tls_error(
                    err, "failed cloning TlsConnector with shard-local cache"
                )
        else:
            shard_tls = Optional(
                _build_default_tls_connector(self.enable_h1, self.enable_h2)
            )

        var dns_res: Optional[AsyncDnsResolver] = None
        if case .some(ref ns) = self.dns_nameserver:
            dns_res = Optional(
                AsyncDnsResolver(
                    nameserver=ns.copy(), timeout=self.connect_timeout
                )
            )

        var pool = ClientPool(
            pool_config=self.pool_config(),
            timeout_config=self.timeout_config(),
            tls_connector=shard_tls^,
            dns_resolver=dns_res^,
            h2_settings=self.h2_settings.to_h2_config(),
            h1_limits=self.h1_limits.to_h1_limits(),
        )
        var jar: Optional[CookieJar] = None
        if case .some(jcfg) = self.cookie_jar_config:
            jar = Optional(CookieJar(jcfg))
        return HttpClient(
            pool^, redirect_policy=self.redirect_policy, cookie_jar=jar^
        )


struct ClientBuilder(Copyable, Defaultable, Movable, Send):
    """Fluent builder for `ClientConfig`."""

    var _cfg: ClientConfig

    def __init__(out self):
        self._cfg = ClientConfig()

    @inline(.always)
    def tls_connector(var self, var connector: TlsConnector) -> Self:
        self._cfg.tls_connector = Optional(connector^)
        self._cfg.tls_disabled = False
        return self^

    @inline(.always)
    def no_tls(var self) -> Self:
        """Disables TLS completely; `build()` / `build_local()` construct zero `TlsConnector`s.
        """
        self._cfg.tls_connector = None
        self._cfg.tls_disabled = True
        return self^

    @inline(.always)
    def connect_timeout(var self, timeout: Duration) -> Self:
        self._cfg.connect_timeout = timeout
        return self^

    @inline(.always)
    def request_timeout(var self, timeout: Optional[Duration]) -> Self:
        self._cfg.request_timeout = timeout
        return self^

    @inline(.always)
    def pool_idle_timeout(var self, timeout: Duration) -> Self:
        self._cfg.pool_idle_timeout = timeout
        return self^

    @inline(.always)
    def max_conn_lifetime(var self, lifetime: Optional[Duration]) -> Self:
        self._cfg.max_conn_lifetime = lifetime
        return self^

    @inline(.always)
    def max_idle_per_host(var self, max_idle: Int) -> Self:
        self._cfg.max_idle_per_host = max_idle
        return self^

    @inline(.always)
    def max_total_conns(var self, max_total: Int) -> Self:
        self._cfg.max_total_conns = max_total
        return self^

    @inline(.always)
    def redirect_policy(var self, policy: RedirectPolicy) -> Self:
        self._cfg.redirect_policy = policy
        return self^

    @inline(.always)
    def follow_redirects(
        var self, max_redirects: Int = 10, allow_https_downgrade: Bool = False
    ) -> Self:
        self._cfg.redirect_policy = RedirectPolicy.follow(
            max_redirects=max_redirects,
            allow_https_downgrade=allow_https_downgrade,
        )
        return self^

    @inline(.always)
    def enable_h1(var self, enabled: Bool) -> Self:
        self._cfg.enable_h1 = enabled
        return self^

    @inline(.always)
    def enable_h2(var self, enabled: Bool) -> Self:
        self._cfg.enable_h2 = enabled
        return self^

    @inline(.always)
    def http1_only(var self) -> Self:
        self._cfg.enable_h1 = True
        self._cfg.enable_h2 = False
        self._cfg.h2_prior_knowledge = False
        return self^

    @inline(.always)
    def http2_prior_knowledge(var self) -> Self:
        self._cfg.enable_h1 = False
        self._cfg.enable_h2 = True
        self._cfg.h2_prior_knowledge = True
        return self^

    @inline(.always)
    def h2_prior_knowledge(var self, enabled: Bool) -> Self:
        self._cfg.h2_prior_knowledge = enabled
        return self^

    @inline(.always)
    def max_unread_body_drain_bytes(var self, max_bytes: Int) -> Self:
        self._cfg.max_unread_body_drain_bytes = max_bytes
        return self^

    @inline(.always)
    def dns_nameserver(var self, addr: SockAddr) -> Self:
        self._cfg.dns_nameserver = Optional(addr.copy())
        return self^

    @inline(.always)
    def h2_settings(var self, settings: H2SettingsConfig) -> Self:
        self._cfg.h2_settings = settings
        return self^

    @inline(.always)
    def h1_limits(var self, limits: LimitsConfig) -> Self:
        self._cfg.h1_limits = limits
        return self^

    @inline(.always)
    def cookie_store(var self, enabled: Bool) -> Self:
        """Enables or disables the shard-local RFC 6265 `CookieJar` with default limits.
        """
        if enabled:
            self._cfg.cookie_jar_config = Optional(CookieJarConfig())
        else:
            self._cfg.cookie_jar_config = None
        return self^

    @inline(.always)
    def cookie_jar(var self, config: CookieJarConfig) -> Self:
        """Enables the shard-local RFC 6265 `CookieJar` with explicit `CookieJarConfig` bounds.
        """
        self._cfg.cookie_jar_config = Optional(config)
        return self^

    def build(self) raises HttpError -> ClientConfig:
        """Validates and materializes a shared `ClientConfig`.

        When TLS is enabled and no custom `TlsConnector` was provided, builds
        one shared default `TlsConnector` upfront so copying `ClientConfig`
        across shards reuses the shared `SSL_CTX` via `.with_shard_local_cache()`.
        """
        self._cfg.validate()
        var out = self._cfg.copy()
        if not out.tls_disabled and not Bool(out.tls_connector):
            out.tls_connector = Optional(
                _build_default_tls_connector(out.enable_h1, out.enable_h2)
            )
        return out^

    def build_local[I: Io](self, mut io: I) raises HttpError -> HttpClient:
        self._cfg.validate()
        return self._cfg.build_local(io)
