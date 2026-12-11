"""Shard-local RFC 6265 / 6265bis HTTP client `CookieJar` (`perno_http.spi`).

Implements deterministic, bounded client cookie storage driven exclusively by
`io.io_wall_now_ns()` (virtual-clock safe under `SimProactor` DST):
  - Configurable caps: `max_total_cookies=4096`, `max_cookies_per_domain=50`,
    `max_cookie_bytes=4096` with deterministic LRU eviction.
  - Rejects IP-literal `Domain=` attributes and bare TLD `Domain=` cookies.
  - Enforces `Secure`, `__Host-`, and `__Secure-` prefix invariants.
  - `Max-Age` overrides `Expires`; `Max-Age <= 0` or past `Expires` deletes.
  - RFC 6265 §5.4 ordering (longest path first, then earliest creation time).
"""

from std.collections import List, Span

from perno.bytes import Bytes, BytesMut
from perno.spi import Io, Send
from perno_http.headers import HeaderId, HeaderMap
from perno_http.uri import Uri
from perno_http.wire import (
    Cookie,
    ascii_starts_with_ignore_case,
    validate_cookie_domain,
    validate_cookie_path,
)


comptime COOKIE_JAR_DEFAULT_MAX_TOTAL: Int = 4096
comptime COOKIE_JAR_DEFAULT_MAX_PER_DOMAIN: Int = 50
comptime COOKIE_JAR_DEFAULT_MAX_COOKIE_BYTES: Int = 4096


@fieldwise_init
struct CookieJarConfig(
    Copyable, Defaultable, Equatable, Movable, Send, TrivialRegisterPassable
):
    """Resource bounds for `CookieJar` (Sendable across worker shards)."""

    var max_total_cookies: Int
    var max_cookies_per_domain: Int
    var max_cookie_bytes: Int

    @inline(.always)
    def __init__(out self):
        self.max_total_cookies = COOKIE_JAR_DEFAULT_MAX_TOTAL
        self.max_cookies_per_domain = COOKIE_JAR_DEFAULT_MAX_PER_DOMAIN
        self.max_cookie_bytes = COOKIE_JAR_DEFAULT_MAX_COOKIE_BYTES


@fieldwise_init
struct _StoredCookie(Copyable, Deinitable, Movable):
    var name: String
    var value: String
    var domain: String
    var host_only: Bool
    var path: String
    var secure: Bool
    var http_only: Bool
    var persistent: Bool
    var expires_at_secs: UInt64
    var creation_seq: UInt64
    var last_access_seq: UInt64


@inline(.always)
def _ascii_lower_byte(b: UInt8) -> UInt8:
    if b >= UInt8(ord("A")) and b <= UInt8(ord("Z")):
        return b + 32
    return b


def _lowercase_string(s: Span[UInt8, _]) -> String:
    var out = String(capacity_bytes=len(s))
    for i in range(len(s)):
        out.append(Codepoint(_ascii_lower_byte(s[i])))
    return out^


def _is_ip_literal(host: Span[UInt8, _]) -> Bool:
    """Returns True if `host` is an IPv6 literal, IPv4 dotted-quad, or all-numeric host.
    """
    var n = len(host)
    if n == 0:
        return False
    var all_digits_or_dot = True
    var last_dot = -1
    for i in range(n):
        var b = host[i]
        if b == UInt8(ord(":")) or b == UInt8(ord("[")) or b == UInt8(ord("]")):
            return True
        if b == UInt8(ord(".")):
            last_dot = i
            continue
        if b < UInt8(ord("0")) or b > UInt8(ord("9")):
            all_digits_or_dot = False
    if all_digits_or_dot:
        return True
    # RFC 3696 / WHATWG: numeric-only final label cannot be a valid DNS TLD
    var tld_start = last_dot + 1
    if tld_start < n:
        var tld_all_digits = True
        for i in range(tld_start, n):
            var b = host[i]
            if b < UInt8(ord("0")) or b > UInt8(ord("9")):
                tld_all_digits = False
                break
        if tld_all_digits:
            return True
    return False


def _is_bare_tld(domain: Span[UInt8, _]) -> Bool:
    """Returns True if `domain` has no interior dot (e.g. `com`, `org`, `localhost`).
    """
    var n = len(domain)
    if n == 0:
        return True
    for i in range(n):
        if domain[i] == UInt8(ord(".")):
            return False
    return True


def _domain_matches(req_host: String, cookie_domain: String) -> Bool:
    """RFC 6265 §5.1.3 domain-matching (both inputs already lowercased)."""
    var rh = req_host.as_bytes()
    var cd = cookie_domain.as_bytes()
    var rn = len(rh)
    var cn = len(cd)
    if rn == cn:
        for i in range(rn):
            if rh[i] != cd[i]:
                return False
        return True
    if rn <= cn:
        return False
    var diff = rn - cn
    if rh[diff - 1] != UInt8(ord(".")):
        return False
    for i in range(cn):
        if rh[diff + i] != cd[i]:
            return False
    return True


def _default_cookie_path(uri: Uri) -> String:
    """Computes RFC 6265 §5.1.4 default-path from `uri.raw_path()`."""
    var raw_p = uri.raw_path()
    var sp = raw_p.as_span()
    var n = len(sp)
    if n == 0 or sp[0] != UInt8(ord("/")):
        return String("/")
    var last_slash = 0
    for i in range(1, n):
        if sp[i] == UInt8(ord("/")):
            last_slash = i
    if last_slash == 0:
        return String("/")
    return String(
        from_utf8_lossy=sp.unsafe_subspan(offset=0, length=last_slash)
    )


def _path_matches(
    req_path: Span[UInt8, _], cookie_path: Span[UInt8, _]
) -> Bool:
    """RFC 6265 §5.1.4 path-matching."""
    var rn = len(req_path)
    var cn = len(cookie_path)
    if cn == 0:
        return True
    if rn < cn:
        return False
    for i in range(cn):
        if req_path[i] != cookie_path[i]:
            return False
    if rn == cn:
        return True
    if cookie_path[cn - 1] == UInt8(ord("/")):
        return True
    return req_path[cn] == UInt8(ord("/"))


struct CookieJar(Defaultable, Deinitable, Movable, Sized):
    """Shard-local (`!Send`) RFC 6265 HTTP client cookie store with bounded LRU eviction.
    """

    var config: CookieJarConfig
    var _entries: List[_StoredCookie]
    var _next_seq: UInt64

    def __init__(out self):
        self.config = CookieJarConfig()
        self._entries = List[_StoredCookie]()
        self._next_seq = 1

    def __init__(out self, config: CookieJarConfig):
        var cfg = config
        if cfg.max_total_cookies < 1:
            cfg.max_total_cookies = 1
        if cfg.max_cookies_per_domain < 1:
            cfg.max_cookies_per_domain = 1
        if cfg.max_cookie_bytes < 1:
            cfg.max_cookie_bytes = 1
        self.config = cfg
        self._entries = List[_StoredCookie]()
        self._next_seq = 1

    @inline(.always)
    def __len__(self) -> Int:
        return len(self._entries)

    @inline(.always)
    def clear(mut self):
        self._entries.clear()

    def _bump_seq(mut self) -> UInt64:
        var s = self._next_seq
        self._next_seq += 1
        return s

    def purge_expired(mut self, now_ns: UInt64):
        """Removes all persistent cookies expired at or before `now_ns`."""
        var now_secs = now_ns // UInt64(1_000_000_000)
        var i = 0
        while i < len(self._entries):
            if (
                self._entries[i].persistent
                and self._entries[i].expires_at_secs <= now_secs
            ):
                var last = len(self._entries) - 1
                if i != last:
                    self._entries[i] = self._entries[last].copy()
                _ = self._entries.pop()
            else:
                i += 1

    def _delete_exact(mut self, name: String, domain: String, path: String):
        for i in range(len(self._entries)):
            if (
                self._entries[i].name == name
                and self._entries[i].domain == domain
                and self._entries[i].path == path
            ):
                var last = len(self._entries) - 1
                if i != last:
                    self._entries[i] = self._entries[last].copy()
                _ = self._entries.pop()
                return

    def _evict_lru_for_domain(mut self, domain: String):
        var best_idx = -1
        var best_seq = UInt64.max
        for i in range(len(self._entries)):
            if self._entries[i].domain == domain:
                if best_idx < 0 or self._entries[i].last_access_seq < best_seq:
                    best_idx = i
                    best_seq = self._entries[i].last_access_seq
        if best_idx >= 0:
            var last = len(self._entries) - 1
            if best_idx != last:
                self._entries[best_idx] = self._entries[last].copy()
            _ = self._entries.pop()

    def _evict_lru_global(mut self):
        if len(self._entries) == 0:
            return
        var best_idx = 0
        var best_seq = self._entries[0].last_access_seq
        for i in range(1, len(self._entries)):
            if self._entries[i].last_access_seq < best_seq:
                best_idx = i
                best_seq = self._entries[i].last_access_seq
        var last = len(self._entries) - 1
        if best_idx != last:
            self._entries[best_idx] = self._entries[last].copy()
        _ = self._entries.pop()

    def store_set_cookie(
        mut self, uri: Uri, raw_set_cookie: Span[UInt8, _], now_ns: UInt64
    ) -> Bool:
        """Validates and ingests one `Set-Cookie` header value for `uri` at `now_ns`.

        Returns `True` if the cookie was accepted (stored, updated, or deleted),
        or `False` if rejected by RFC 6265 / security policy.
        """
        if (
            len(raw_set_cookie) == 0
            or len(raw_set_cookie) > self.config.max_cookie_bytes
        ):
            return False

        var cookie: Cookie
        try:
            cookie = Cookie.parse_set_cookie(raw_set_cookie)
        except:
            return False

        if (
            cookie.name.byte_length() + cookie.value.byte_length()
            > self.config.max_cookie_bytes
        ):
            return False

        var req_host = uri.normalized_host()
        if req_host.byte_length() == 0:
            return False
        var req_is_https = uri.is_https()
        var req_is_ip = _is_ip_literal(req_host.as_bytes())

        # RFC 6265bis: non-HTTPS origins cannot set Secure cookies
        if cookie.secure and not req_is_https:
            return False

        var name_bytes = cookie.name.as_bytes()
        if ascii_starts_with_ignore_case(name_bytes, "__Secure-"):
            if not cookie.secure or not req_is_https:
                return False

        var is_host_prefix = ascii_starts_with_ignore_case(
            name_bytes, "__Host-"
        )
        if is_host_prefix:
            if not cookie.secure or not req_is_https:
                return False
            if Bool(cookie.domain):
                return False
            var has_root_path = False
            if case .some(ref p) = cookie.path:
                has_root_path = p == "/"
            if not has_root_path:
                return False

        var store_domain: String
        var host_only: Bool
        if case .some(ref raw_dom) = cookie.domain:
            var dom_sp = raw_dom.as_bytes()
            if len(dom_sp) > 0 and dom_sp[0] == UInt8(ord(".")):
                dom_sp = dom_sp.unsafe_subspan(offset=1, length=len(dom_sp) - 1)
            if len(dom_sp) == 0:
                return False
            try:
                validate_cookie_domain(dom_sp)
            except:
                return False
            var norm_dom = _lowercase_string(dom_sp)
            # Reject IP-literal Domain= and bare TLD Domain=
            if req_is_ip or _is_ip_literal(norm_dom.as_bytes()):
                return False
            if _is_bare_tld(norm_dom.as_bytes()):
                return False
            if not _domain_matches(req_host, norm_dom):
                return False
            store_domain = norm_dom^
            host_only = False
        else:
            store_domain = req_host^
            host_only = True

        var store_path: String
        if case .some(ref raw_path) = cookie.path:
            var p_sp = raw_path.as_bytes()
            if len(p_sp) > 0 and p_sp[0] == UInt8(ord("/")):
                try:
                    validate_cookie_path(p_sp)
                    store_path = raw_path
                except:
                    store_path = _default_cookie_path(uri)
            else:
                store_path = _default_cookie_path(uri)
        else:
            store_path = _default_cookie_path(uri)

        var now_secs = now_ns // UInt64(1_000_000_000)
        self.purge_expired(now_ns)

        # Expiration: Max-Age takes strict precedence over Expires (RFC 6265 §5.3)
        var persistent = False
        var expires_at_secs: UInt64 = 0
        if case .some(ma) = cookie.max_age:
            if ma <= 0:
                self._delete_exact(cookie.name, store_domain, store_path)
                return True
            persistent = True
            var delta = UInt64(ma)
            expires_at_secs = (
                now_secs + delta if UInt64.max - now_secs
                > delta else UInt64.max
            )
        elif case .some(exp) = cookie.expires:
            if exp <= now_secs:
                self._delete_exact(cookie.name, store_domain, store_path)
                return True
            persistent = True
            expires_at_secs = exp

        # Replace existing cookie with identical (name, domain, path)
        for i in range(len(self._entries)):
            if (
                self._entries[i].name == cookie.name
                and self._entries[i].domain == store_domain
                and self._entries[i].path == store_path
            ):
                # RFC 6265bis: non-HTTPS origin cannot overwrite existing Secure cookie
                if self._entries[i].secure and not req_is_https:
                    return False
                var access_seq = self._bump_seq()
                self._entries[i].value = cookie.value
                self._entries[i].host_only = host_only
                self._entries[i].secure = cookie.secure
                self._entries[i].http_only = cookie.http_only
                self._entries[i].persistent = persistent
                self._entries[i].expires_at_secs = expires_at_secs
                self._entries[i].last_access_seq = access_seq
                return True

        # Enforce per-domain cap via deterministic LRU eviction
        var domain_count = 0
        for i in range(len(self._entries)):
            if self._entries[i].domain == store_domain:
                domain_count += 1
        while domain_count >= self.config.max_cookies_per_domain:
            self._evict_lru_for_domain(store_domain)
            domain_count -= 1

        # Enforce global cap via deterministic LRU eviction
        while len(self._entries) >= self.config.max_total_cookies:
            self._evict_lru_global()

        var seq = self._bump_seq()
        var c_secure = cookie.secure
        var c_http_only = cookie.http_only
        self._entries.append(
            _StoredCookie(
                name=cookie.name.copy(),
                value=cookie.value.copy(),
                domain=store_domain^,
                host_only=host_only,
                path=store_path^,
                secure=c_secure,
                http_only=c_http_only,
                persistent=persistent,
                expires_at_secs=expires_at_secs,
                creation_seq=seq,
                last_access_seq=seq,
            )
        )
        return True

    def store_from_headers(
        mut self, uri: Uri, headers: HeaderMap, now_ns: UInt64
    ) -> Int:
        """Ingests all `Set-Cookie` headers from `headers` for `uri` at `now_ns`.
        """
        var accepted = 0
        for i in range(len(headers)):
            ref entry = headers[i]
            if entry.id == HeaderId.SET_COOKIE:
                if self.store_set_cookie(uri, entry.value_span(), now_ns):
                    accepted += 1
        return accepted

    def store_from_headers_with_io[
        I: Io
    ](mut self, mut io: I, uri: Uri, headers: HeaderMap) -> Int:
        """Convenience wrapper reading wall clock via `io.io_wall_now_ns()`."""
        return self.store_from_headers(uri, headers, io.io_wall_now_ns())

    def cookie_header_for(
        mut self, uri: Uri, now_ns: UInt64
    ) -> Optional[Bytes]:
        """Builds an RFC 6265 §5.4 `Cookie` header value matching `uri` at `now_ns`.
        """
        self.purge_expired(now_ns)
        if len(self._entries) == 0:
            return None

        var req_host = uri.normalized_host()
        if req_host.byte_length() == 0:
            return None
        var req_is_https = uri.is_https()
        var req_is_ip = _is_ip_literal(req_host.as_bytes())
        var raw_path = uri.raw_path()
        var req_path_sp = (
            raw_path.as_span() if len(raw_path) > 0 else "/".as_bytes()
        )

        var matched = List[Int]()
        for i in range(len(self._entries)):
            ref e = self._entries[i]
            if e.secure and not req_is_https:
                continue
            if e.host_only:
                if e.domain != req_host:
                    continue
            else:
                if req_is_ip or not _domain_matches(req_host, e.domain):
                    continue
            if not _path_matches(req_path_sp, e.path.as_bytes()):
                continue
            matched.append(i)

        if len(matched) == 0:
            return None

        # RFC 6265 §5.4 ordering: longer path first, then earlier creation_seq
        for i in range(1, len(matched)):
            var key_idx = matched[i]
            var key_plen = self._entries[key_idx].path.byte_length()
            var key_cseq = self._entries[key_idx].creation_seq
            var j = i - 1
            while j >= 0:
                var prev_idx = matched[j]
                var prev_plen = self._entries[prev_idx].path.byte_length()
                var prev_cseq = self._entries[prev_idx].creation_seq
                var key_before = (key_plen > prev_plen) or (
                    key_plen == prev_plen and key_cseq < prev_cseq
                )
                if not key_before:
                    break
                matched[j + 1] = prev_idx
                j -= 1
            matched[j + 1] = key_idx

        var total_cap = 0
        for i in range(len(matched)):
            var idx = matched[i]
            total_cap += (
                self._entries[idx].name.byte_length()
                + 1
                + self._entries[idx].value.byte_length()
                + 2
            )
            self._entries[idx].last_access_seq = self._bump_seq()

        var bm = BytesMut(capacity=total_cap)
        for i in range(len(matched)):
            if i > 0:
                bm.extend("; ".as_bytes())
            var idx = matched[i]
            bm.extend(self._entries[idx].name.as_bytes())
            bm.push(UInt8(ord("=")))
            bm.extend(self._entries[idx].value.as_bytes())
        return Optional(bm^.freeze())

    def cookie_header_for_with_io[
        I: Io
    ](mut self, mut io: I, uri: Uri) -> Optional[Bytes]:
        """Convenience wrapper reading wall clock via `io.io_wall_now_ns()`."""
        return self.cookie_header_for(uri, io.io_wall_now_ns())
