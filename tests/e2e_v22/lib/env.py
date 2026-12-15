"""Environment probes, binary discovery, ephemeral keys, and isolated E2EContext."""

from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Union


class MissingBinaryError(AssertionError):
    """Raised when a required T0 target binary (hfs or hfsd) is missing or non-executable."""


class UnqualifiedEnvError(Exception):
    """Raised when a genuine T1/T2/T2+ test runs on an unqualified host (maps to exit 77)."""


@dataclass(frozen=True)
class CmdResult:
    """Captured result from an opaque-box subprocess invocation."""

    cmd: Tuple[str, ...]
    returncode: int
    stdout_bytes: bytes
    stderr_bytes: bytes
    duration_ms: float

    @property
    def stdout(self) -> str:
        return self.stdout_bytes.decode("utf-8", errors="replace")

    @property
    def stderr(self) -> str:
        return self.stderr_bytes.decode("utf-8", errors="replace")


def find_openssl3() -> Optional[str]:
    """Locate an OpenSSL 3.x binary supporting Ed25519 (-rawin)."""
    candidates: List[str] = []
    env_ossl = os.environ.get("HFS_OPENSSL_BIN")
    if env_ossl:
        candidates.append(env_ossl)
    candidates.extend(
        [
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
        ]
    )
    which_ossl = shutil.which("openssl")
    if which_ossl:
        candidates.append(which_ossl)

    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        p = pathlib.Path(cand)
        if not (p.is_file() and os.access(p, os.X_OK)):
            continue
        try:
            proc = subprocess.run(
                [str(p), "version"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0 and "OpenSSL 3" in proc.stdout:
                return str(p)
        except Exception:
            continue
    return None


@dataclass(frozen=True)
class HostCapabilities:
    """Truthful host OS/kernel/hardware capability probes (never faked on macOS)."""

    system: str
    is_macos: bool
    is_linux: bool
    kernel_release: str
    arch: str
    has_kvm: bool
    has_dev_fuse: bool
    has_io_uring: bool
    has_dm_flakey: bool
    has_netns: bool
    has_systemd: bool
    has_t2_lab: bool
    has_t2_plus_lab: bool
    openssl3_bin: Optional[str]

    def t1_missing_reasons(
        self,
        *,
        kvm: bool = False,
        fuse: bool = False,
        dm_flakey: bool = False,
        netns: bool = False,
        io_uring: bool = False,
        systemd: bool = False,
    ) -> List[str]:
        reasons: List[str] = []
        if not self.is_linux:
            reasons.append(
                f"host OS is {self.system} ({self.arch}); T1 requires Linux KVM/kernel environment"
            )
            return reasons
        if kvm and not self.has_kvm:
            reasons.append("/dev/kvm missing or inaccessible")
        if fuse and not self.has_dev_fuse:
            reasons.append("/dev/fuse missing")
        if dm_flakey and not self.has_dm_flakey:
            reasons.append("dm-flakey / dmsetup unavailable")
        if netns and not self.has_netns:
            reasons.append("Linux network namespaces (ip netns / root) unavailable")
        if io_uring and not self.has_io_uring:
            reasons.append("Linux io_uring unavailable on this kernel")
        if systemd and not self.has_systemd:
            reasons.append("systemd runtime unavailable")
        return reasons


def _parse_linux_kernel_tuple(release: str) -> Tuple[int, int]:
    parts = release.split("-", 1)[0].split(".")
    try:
        return int(parts[0]), int(parts[1])
    except (IndexError, ValueError):
        return 0, 0


def probe_host_capabilities() -> HostCapabilities:
    system = platform.system()
    is_macos = system == "Darwin"
    is_linux = system == "Linux"
    kernel_release = platform.release()
    arch = platform.machine()

    has_kvm = False
    has_dev_fuse = False
    has_io_uring = False
    has_dm_flakey = False
    has_netns = False
    has_systemd = False
    has_t2_lab = False
    has_t2_plus_lab = False

    if is_linux:
        has_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
        has_dev_fuse = os.path.exists("/dev/fuse") and os.access("/dev/fuse", os.R_OK | os.W_OK)
        kmaj, kmin = _parse_linux_kernel_tuple(kernel_release)
        has_io_uring = (kmaj, kmin) >= (5, 10) and not os.path.exists(
            "/proc/sys/kernel/io_uring_disabled"
        )
        if os.path.exists("/proc/sys/kernel/io_uring_disabled"):
            try:
                val = pathlib.Path("/proc/sys/kernel/io_uring_disabled").read_text().strip()
                has_io_uring = (kmaj, kmin) >= (5, 10) and val == "0"
            except OSError:
                has_io_uring = False

        has_dmsetup = shutil.which("dmsetup") is not None
        if has_dmsetup:
            has_dm_flakey = os.path.exists("/sys/module/dm_flakey")
            if not has_dm_flakey and shutil.which("modprobe") is not None:
                try:
                    mp = subprocess.run(
                        ["modprobe", "-n", "dm-flakey"],
                        capture_output=True,
                        timeout=3,
                    )
                    has_dm_flakey = mp.returncode == 0
                except Exception:
                    has_dm_flakey = False

        has_netns = shutil.which("ip") is not None and os.geteuid() == 0
        has_systemd = os.path.isdir("/run/systemd/system") and shutil.which("systemctl") is not None

        t2_cfg = os.environ.get("HFS_T2_LAB_CONFIG", "").strip()
        if t2_cfg and pathlib.Path(t2_cfg).is_file():
            has_t2_lab = True
        t2p_cfg = os.environ.get("HFS_T2_PLUS_LAB_CONFIG", "").strip()
        if t2p_cfg and pathlib.Path(t2p_cfg).is_file():
            has_t2_plus_lab = True

    return HostCapabilities(
        system=system,
        is_macos=is_macos,
        is_linux=is_linux,
        kernel_release=kernel_release,
        arch=arch,
        has_kvm=has_kvm,
        has_dev_fuse=has_dev_fuse,
        has_io_uring=has_io_uring,
        has_dm_flakey=has_dm_flakey,
        has_netns=has_netns,
        has_systemd=has_systemd,
        has_t2_lab=has_t2_lab,
        has_t2_plus_lab=has_t2_plus_lab,
        openssl3_bin=find_openssl3(),
    )


# --- Compact pure-Python RFC 8032 Ed25519 fallback when OpenSSL 3 is absent ---
_ED_Q = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, _ED_Q - 2, _ED_Q) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_GY = 4 * pow(5, _ED_Q - 2, _ED_Q) % _ED_Q
_ED_GX = _ed_xrecover(_ED_GY)
_ED_G = (_ED_GX, _ED_GY)


def _ed_point_add(p: Tuple[int, int], q: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = p
    x2, y2 = q
    x3 = ((x1 * y2 + x2 * y1) * pow(1 + _ED_D * x1 * x2 * y1 * y2, _ED_Q - 2, _ED_Q)) % _ED_Q
    y3 = ((y1 * y2 + x1 * x2) * pow(1 - _ED_D * x1 * x2 * y1 * y2, _ED_Q - 2, _ED_Q)) % _ED_Q
    return (x3, y3)


def _ed_scalarmult(p: Tuple[int, int], e: int) -> Tuple[int, int]:
    res = (0, 1)
    cur = p
    while e > 0:
        if e & 1:
            res = _ed_point_add(res, cur)
        cur = _ed_point_add(cur, cur)
        e >>= 1
    return res


def _ed_encodepoint(p: Tuple[int, int]) -> bytes:
    x, y = p
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _ed_decodepoint(s: bytes) -> Tuple[int, int]:
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = _ed_xrecover(y)
    if (x & 1) != (s[31] >> 7):
        x = _ED_Q - x
    return (x, y)


def _ed_secret_expand(seed: bytes) -> Tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def _ed_public_from_seed(seed: bytes) -> bytes:
    a, _ = _ed_secret_expand(seed)
    return _ed_encodepoint(_ed_scalarmult(_ED_G, a))


def _ed_sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _ed_secret_expand(seed)
    pk = _ed_encodepoint(_ed_scalarmult(_ED_G, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    r_pt = _ed_encodepoint(_ed_scalarmult(_ED_G, r))
    k = int.from_bytes(hashlib.sha512(r_pt + pk + msg).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_pt + s.to_bytes(32, "little")


def _ed_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    try:
        a_pt = _ed_decodepoint(pk)
        r_pt = _ed_decodepoint(sig[:32])
        s = int.from_bytes(sig[32:], "little")
        if s >= _ED_L:
            return False
        k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % _ED_L
        return _ed_scalarmult(_ED_G, s) == _ed_point_add(r_pt, _ed_scalarmult(a_pt, k))
    except Exception:
        return False


def _wrap_pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _unwrap_pem(pem_text: str) -> bytes:
    body = [
        line.strip()
        for line in pem_text.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    return base64.b64decode("".join(body).encode("ascii"))


class EphemeralKeys:
    """Deterministic ephemeral Ed25519 keypairs and X.509 test PKI inside ctx.workdir."""

    _PKCS8_ED25519_PREFIX = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20"
    _SPKI_ED25519_PREFIX = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00"

    def __init__(self, workdir: pathlib.Path, openssl3_bin: Optional[str] = None) -> None:
        self.keydir = workdir / ".keys"
        self.keydir.mkdir(parents=True, exist_ok=True)
        self.openssl3_bin = openssl3_bin or find_openssl3()
        self._seeds: Dict[str, bytes] = {}

    def _seed_for(self, label: str) -> bytes:
        if label not in self._seeds:
            self._seeds[label] = hashlib.sha256(
                f"harnessfs-v22-e2e-ephemeral:{label}".encode("utf-8")
            ).digest()
        return self._seeds[label]

    def _safe_name(self, label: str) -> str:
        sanitized = "".join(
            ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in label
        )
        digest = hashlib.sha256(label.encode("utf-8")).hexdigest()[:8]
        return f"{sanitized}_{digest}"

    def ed25519_keypair(self, label: str) -> Tuple[pathlib.Path, pathlib.Path]:
        """Return deterministic (priv_pem_path, pub_pem_path) for label."""
        safe = self._safe_name(label)
        priv_p = self.keydir / f"{safe}.ed25519.key.pem"
        pub_p = self.keydir / f"{safe}.ed25519.pub.pem"
        if priv_p.is_file() and pub_p.is_file():
            return priv_p, pub_p

        seed = self._seed_for(label)
        priv_der = self._PKCS8_ED25519_PREFIX + seed
        priv_p.write_text(_wrap_pem("PRIVATE KEY", priv_der), encoding="utf-8")
        os.chmod(priv_p, 0o600)

        if self.openssl3_bin:
            proc = subprocess.run(
                [self.openssl3_bin, "pkey", "-in", str(priv_p), "-pubout", "-out", str(pub_p)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode == 0 and pub_p.is_file():
                return priv_p, pub_p

        pub_raw = _ed_public_from_seed(seed)
        pub_der = self._SPKI_ED25519_PREFIX + pub_raw
        pub_p.write_text(_wrap_pem("PUBLIC KEY", pub_der), encoding="utf-8")
        return priv_p, pub_p

    def sign_ed25519(self, label: str, message: bytes) -> bytes:
        """Sign message deterministically using the Ed25519 key for label."""
        priv_p, _ = self.ed25519_keypair(label)
        if self.openssl3_bin:
            with tempfile.TemporaryDirectory(dir=str(self.keydir)) as td:
                msg_f = pathlib.Path(td) / "msg.bin"
                sig_f = pathlib.Path(td) / "sig.bin"
                msg_f.write_bytes(message)
                proc = subprocess.run(
                    [
                        self.openssl3_bin,
                        "pkeyutl",
                        "-sign",
                        "-inkey",
                        str(priv_p),
                        "-rawin",
                        "-in",
                        str(msg_f),
                        "-out",
                        str(sig_f),
                    ],
                    capture_output=True,
                    timeout=10,
                )
                if proc.returncode == 0 and sig_f.is_file():
                    return sig_f.read_bytes()
        return _ed_sign(self._seed_for(label), message)

    def verify_ed25519(self, pub_pem: pathlib.Path, message: bytes, signature: bytes) -> bool:
        """Verify an Ed25519 signature against pub_pem."""
        if self.openssl3_bin:
            with tempfile.TemporaryDirectory(dir=str(self.keydir)) as td:
                msg_f = pathlib.Path(td) / "msg.bin"
                sig_f = pathlib.Path(td) / "sig.bin"
                msg_f.write_bytes(message)
                sig_f.write_bytes(signature)
                proc = subprocess.run(
                    [
                        self.openssl3_bin,
                        "pkeyutl",
                        "-verify",
                        "-pubin",
                        "-inkey",
                        str(pub_pem),
                        "-rawin",
                        "-in",
                        str(msg_f),
                        "-sigfile",
                        str(sig_f),
                    ],
                    capture_output=True,
                    timeout=10,
                )
                if proc.returncode == 0:
                    return True
                return False
        pub_der = _unwrap_pem(pub_pem.read_text(encoding="utf-8"))
        if not pub_der.startswith(self._SPKI_ED25519_PREFIX):
            return False
        pub_raw = pub_der[len(self._SPKI_ED25519_PREFIX) :]
        return _ed_verify(pub_raw, message, signature)

    def x509_self_signed(self, label: str, cn: str = "hfs-e2e-test") -> Tuple[pathlib.Path, pathlib.Path]:
        """Generate a self-signed X.509 certificate and private key in workdir."""
        safe = self._safe_name(label)
        key_p = self.keydir / f"{safe}.x509.key.pem"
        cert_p = self.keydir / f"{safe}.x509.cert.pem"
        if key_p.is_file() and cert_p.is_file():
            return key_p, cert_p

        if self.openssl3_bin:
            priv_p, _ = self.ed25519_keypair(label)
            key_p.write_text(priv_p.read_text(encoding="utf-8"), encoding="utf-8")
            os.chmod(key_p, 0o600)
            subprocess.run(
                [
                    self.openssl3_bin,
                    "req",
                    "-new",
                    "-x509",
                    "-key",
                    str(key_p),
                    "-subj",
                    f"/CN={cn}",
                    "-days",
                    "30",
                    "-out",
                    str(cert_p),
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            return key_p, cert_p

        ossl = shutil.which("openssl")
        if not ossl:
            raise RuntimeError("No openssl binary available to generate X.509 cert")
        subprocess.run(
            [
                ossl,
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                str(key_p),
                "-subj",
                f"/CN={cn}",
                "-days",
                "30",
                "-out",
                str(cert_p),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
        os.chmod(key_p, 0o600)
        return key_p, cert_p

    def role_keys(self) -> Dict[str, Tuple[pathlib.Path, pathlib.Path]]:
        """Generate isolated deterministic keypairs for all 5 HarnessFS key roles."""
        roles = (
            "consensus_voter",
            "capability_issuer",
            "node_receipt",
            "mtls_identity",
            "developer_ci",
        )
        return {role: self.ed25519_keypair(f"role_{role}") for role in roles}


def _is_exec_file(p: pathlib.Path) -> bool:
    return p.is_file() and os.access(p, os.X_OK)


def discover_binary(
    name: str,
    *,
    explicit: Optional[Union[str, pathlib.Path]] = None,
    env_var: Optional[str] = None,
    repo_root: Optional[pathlib.Path] = None,
) -> Optional[pathlib.Path]:
    """Discover executable binary in strict order: CLI flag -> env -> .hfs-build -> build -> PATH."""
    if explicit is not None:
        p = pathlib.Path(explicit).expanduser()
        return p.resolve() if _is_exec_file(p) else None

    if env_var:
        env_val = os.environ.get(env_var, "").strip()
        if env_val:
            p = pathlib.Path(env_val).expanduser()
            return p.resolve() if _is_exec_file(p) else None

    if repo_root is not None:
        for pattern in (
            f".hfs-build/*/tree/**/{name}",
            f".hfs-build/**/{name}",
            f"build/**/{name}",
        ):
            matches = sorted(repo_root.glob(pattern))
            for cand in matches:
                if _is_exec_file(cand):
                    return cand.resolve()

    which_bin = shutil.which(name)
    if which_bin:
        p = pathlib.Path(which_bin)
        if _is_exec_file(p):
            return p.resolve()
    return None


class E2EContext:
    """Isolated per-test execution context with subprocess tracking and cleanup."""

    def __init__(
        self,
        *,
        repo_root: pathlib.Path,
        hfs_bin: Optional[pathlib.Path] = None,
        hfsd_bin: Optional[pathlib.Path] = None,
        workdir: Optional[pathlib.Path] = None,
        host: Optional[HostCapabilities] = None,
        cleanup_workdir: bool = True,
    ) -> None:
        self.repo_root = pathlib.Path(repo_root).resolve()
        if workdir is None:
            self.workdir = pathlib.Path(
                tempfile.mkdtemp(prefix="hfs_e2e_v22_")
            ).resolve()
            self._owns_workdir = cleanup_workdir
        else:
            self.workdir = pathlib.Path(workdir).resolve()
            self.workdir.mkdir(parents=True, exist_ok=True)
            self._owns_workdir = False

        self.hfs_bin = hfs_bin
        self.hfsd_bin = hfsd_bin
        self.advisor_script = (
            self.repo_root / "Docs" / "refactor" / "verify" / "advisor_query.py"
        )
        self.verify_blueprint_script = (
            self.repo_root / "Docs" / "refactor" / "verify" / "verify_v22_blueprint.py"
        )
        self.truth_json_path = (
            self.repo_root / "Docs" / "refactor" / "Blueprint_Topology_Advisor_Truth.json"
        )
        self.host = host or probe_host_capabilities()
        self.keys = EphemeralKeys(self.workdir, openssl3_bin=self.host.openssl3_bin)
        self._spawned_procs: List[subprocess.Popen[bytes]] = []
        self._daemon_logs: Dict[int, Tuple[pathlib.Path, pathlib.Path]] = {}
        self._daemon_seq = 0

    def __enter__(self) -> "E2EContext":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.cleanup()

    def require_hfs(self) -> pathlib.Path:
        if self.hfs_bin is None or not _is_exec_file(self.hfs_bin):
            raise MissingBinaryError(
                "Required target binary 'hfs' not found (checked --hfs-bin, HFS_BIN, .hfs-build, build, PATH)."
            )
        return self.hfs_bin

    def require_hfsd(self) -> pathlib.Path:
        if self.hfsd_bin is None or not _is_exec_file(self.hfsd_bin):
            raise MissingBinaryError(
                "Required target binary 'hfsd' not found (checked --hfsd-bin, HFSD_BIN, .hfs-build, build, PATH)."
            )
        return self.hfsd_bin

    def require_t1(
        self,
        reason: str = "",
        *,
        kvm: bool = False,
        fuse: bool = False,
        dm_flakey: bool = False,
        netns: bool = False,
        io_uring: bool = False,
        systemd: bool = False,
    ) -> None:
        missing = self.host.t1_missing_reasons(
            kvm=kvm,
            fuse=fuse,
            dm_flakey=dm_flakey,
            netns=netns,
            io_uring=io_uring,
            systemd=systemd,
        )
        if missing:
            detail = "; ".join(missing)
            msg = f"{reason}: {detail}" if reason else detail
            raise UnqualifiedEnvError(msg)

    def require_t2(self, reason: str = "") -> None:
        if not self.host.has_t2_lab:
            base = (
                f"host OS={self.host.system} lacks qualified 4-node 25GbE+NVMe T2 lab (HFS_T2_LAB_CONFIG)"
            )
            raise UnqualifiedEnvError(f"{reason}: {base}" if reason else base)

    def require_t2_plus(self, reason: str = "") -> None:
        if not self.host.has_t2_plus_lab:
            base = (
                f"host OS={self.host.system} lacks qualified multi-cell T2+ scale lab (HFS_T2_PLUS_LAB_CONFIG)"
            )
            raise UnqualifiedEnvError(f"{reason}: {base}" if reason else base)

    def _build_env(self, extra_env: Optional[Dict[str, str]], prepend_openssl3: bool) -> Dict[str, str]:
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        if prepend_openssl3 and self.host.openssl3_bin:
            ossl_dir = str(pathlib.Path(self.host.openssl3_bin).parent)
            cur_path = env.get("PATH", "")
            parts = cur_path.split(os.pathsep) if cur_path else []
            if ossl_dir not in parts:
                env["PATH"] = ossl_dir + (os.pathsep + cur_path if cur_path else "")
        return env

    def run_cmd(
        self,
        argv: Sequence[Union[str, bytes, pathlib.Path]],
        *,
        cwd: Optional[pathlib.Path] = None,
        env: Optional[Dict[str, str]] = None,
        input_data: Optional[Union[str, bytes]] = None,
        timeout: float = 30.0,
        prepend_openssl3: bool = False,
    ) -> CmdResult:
        raw_argv: List[Union[str, bytes]] = []
        cmd_strs_list: List[str] = []
        for x in argv:
            if isinstance(x, (bytes, bytearray)):
                bx = bytes(x)
                raw_argv.append(bx)
                cmd_strs_list.append(bx.decode("utf-8", errors="surrogateescape"))
            else:
                sx = str(x)
                raw_argv.append(sx)
                cmd_strs_list.append(sx)
        cmd_strs = tuple(cmd_strs_list)
        merged_env = self._build_env(env, prepend_openssl3)
        stdin_bytes: Optional[bytes]
        if input_data is None:
            stdin_bytes = None
        elif isinstance(input_data, str):
            stdin_bytes = input_data.encode("utf-8")
        else:
            stdin_bytes = input_data

        t0 = time.monotonic()
        proc = subprocess.Popen(
            raw_argv,
            cwd=str(cwd or self.workdir),
            env=merged_env,
            stdin=subprocess.PIPE if stdin_bytes is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._spawned_procs.append(proc)
        try:
            out_b, err_b = proc.communicate(input=stdin_bytes, timeout=timeout)
        except subprocess.TimeoutExpired:
            self._terminate_proc(proc)
            out_b, err_b = proc.communicate()
            raise AssertionError(
                f"Command timed out after {timeout}s: {' '.join(repr(s) for s in cmd_strs)}"
            )
        finally:
            if proc in self._spawned_procs and proc.poll() is not None:
                self._spawned_procs.remove(proc)

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return CmdResult(
            cmd=cmd_strs,
            returncode=proc.returncode,
            stdout_bytes=out_b,
            stderr_bytes=err_b,
            duration_ms=elapsed_ms,
        )

    def run_advisor(
        self,
        args: Sequence[Union[str, pathlib.Path]],
        *,
        optimize_flag: bool = False,
        input_data: Optional[Union[str, bytes]] = None,
        cwd: Optional[pathlib.Path] = None,
        timeout: float = 30.0,
    ) -> CmdResult:
        import sys

        cmd: List[Union[str, pathlib.Path]] = [sys.executable]
        if optimize_flag:
            cmd.append("-O")
        cmd.append(self.advisor_script)
        cmd.extend(args)
        return self.run_cmd(
            cmd,
            cwd=cwd or self.repo_root,
            input_data=input_data,
            timeout=timeout,
            prepend_openssl3=True,
        )

    def spawn_daemon(
        self,
        argv: Sequence[Union[str, pathlib.Path]],
        *,
        cwd: Optional[pathlib.Path] = None,
        env: Optional[Dict[str, str]] = None,
        stdin_pipe: bool = False,
        pass_fds: Sequence[int] = (),
    ) -> subprocess.Popen[bytes]:
        cmd_strs = tuple(str(x) for x in argv)
        merged_env = self._build_env(env, prepend_openssl3=False)

        pass_fds_list: List[int] = [int(fd) for fd in pass_fds]
        i = 0
        while i < len(cmd_strs):
            tok = cmd_strs[i]
            raw_fd: Optional[str] = None
            if tok == "--ready-fd" and i + 1 < len(cmd_strs):
                raw_fd = cmd_strs[i + 1]
                i += 2
            elif tok.startswith("--ready-fd="):
                raw_fd = tok.split("=", 1)[1]
                i += 1
            else:
                i += 1
            if raw_fd is not None:
                try:
                    ready_fd = int(raw_fd)
                except ValueError:
                    ready_fd = -1
                if ready_fd > 2:
                    os.set_inheritable(ready_fd, True)
                    if ready_fd not in pass_fds_list:
                        pass_fds_list.append(ready_fd)
        forwarded_fds = tuple(sorted(set(pass_fds_list)))

        log_dir = self.workdir / ".logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        idx = self._daemon_seq
        self._daemon_seq += 1
        out_path = log_dir / f"daemon_{idx}.stdout.log"
        err_path = log_dir / f"daemon_{idx}.stderr.log"
        out_f = out_path.open("wb")
        err_f = err_path.open("wb")
        try:
            proc = subprocess.Popen(
                cmd_strs,
                cwd=str(cwd or self.workdir),
                env=merged_env,
                stdin=subprocess.PIPE if stdin_pipe else subprocess.DEVNULL,
                stdout=out_f,
                stderr=err_f,
                pass_fds=forwarded_fds,
            )
        finally:
            out_f.close()
            err_f.close()
        self._spawned_procs.append(proc)
        self._daemon_logs[proc.pid] = (out_path, err_path)
        return proc

    def daemon_logs(self, proc: subprocess.Popen[bytes]) -> Tuple[pathlib.Path, pathlib.Path]:
        """Return (stdout_log_path, stderr_log_path) for a daemon started via spawn_daemon."""
        if proc.pid not in self._daemon_logs:
            raise KeyError(f"No log files recorded for daemon pid {proc.pid}")
        return self._daemon_logs[proc.pid]

    @staticmethod
    def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.send_signal(signal.SIGKILL)
                proc.wait(timeout=2)
            except Exception:
                pass

    @staticmethod
    def _force_rmtree(path: pathlib.Path) -> None:
        if not path.exists():
            return
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        for root, dirs, files in os.walk(str(path), topdown=True, followlinks=False):
            try:
                os.chmod(root, 0o700)
            except OSError:
                pass
            for d in dirs:
                dp = os.path.join(root, d)
                if not os.path.islink(dp):
                    try:
                        os.chmod(dp, 0o700)
                    except OSError:
                        pass
            for f in files:
                fp = os.path.join(root, f)
                if not os.path.islink(fp):
                    try:
                        os.chmod(fp, 0o600)
                    except OSError:
                        pass

        def _handle_ro(func: object, p: str, _exc: object) -> None:
            try:
                os.chmod(p, 0o700)
                if callable(func):
                    func(p)
            except OSError:
                pass

        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=_handle_ro)
        else:
            shutil.rmtree(path, onerror=_handle_ro)

    def cleanup(self) -> None:
        for proc in list(self._spawned_procs):
            self._terminate_proc(proc)
        self._spawned_procs.clear()
        if self._owns_workdir and self.workdir.exists():
            self._force_rmtree(self.workdir)
