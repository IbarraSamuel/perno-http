"""Internal Mojo Nightly Compatibility Shim (`perno_compress._compat`).

Centralizes volatile Mojo nightly compiler/stdlib bindings and tested toolchain
version metadata so nightly upgrades touch one isolated compatibility layer.
"""

from std.builtin.rebind import downcast, rebind_var
from std.collections.string.string_span import _get_kgen_string
from std.memory import forget_deinit
from std.sys.compile import optimization_level, sanitize_address

comptime PERNO_COMPRESS_VERSION: StaticString = "0.2.0"
comptime TESTED_MOJO_MIN_VERSION: StaticString = "1.3.0.dev2026120805"
comptime TESTED_MOJO_SNAPSHOT: StaticString = "1.3.0.dev2026120805"
