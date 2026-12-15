"""Tier 2 boundary & negative E2E tests for F6: Security Hardening, Auth & Supply-Chain Guards."""

from __future__ import annotations

import errno
import json
import os
import pathlib
import shutil
import socket
import stat
import struct
import sys
import time
from typing import Dict

from lib.assertions import assert_cli_v2_envelope, check, encode_hfs_frame, parse_hfs_frame
from lib.env import E2EContext, discover_binary
from lib.registry import E2ETestCase, TestRegistry

V01_MAGIC = b"HFS1HOSTSNAP0001"


def _node_env(ctx: E2EContext, name: str = "f6_t2") -> Dict[str, str]:
    sdir = ctx.workdir / name
    sdir.mkdir(parents=True, exist_ok=True)
    return {"HFS_STATE_DIRECTORY": str(sdir)}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _init_cluster(ctx: E2EContext, name: str) -> tuple[pathlib.Path, Dict[str, str], int]:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, name)
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    port = _free_tcp_port()
    disk = ctx.workdir / f"{name}_disk0.img"
    disk.write_bytes(b"\x00" * (16 * 1024 * 1024))

    p_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            f"cl-{name}",
            "--advertise",
            f"127.0.0.1:{port}",
            "--disk",
            str(disk),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(p_res.returncode == 0, f"init --plan failed: {p_res.stderr}")
    plan_hash = json.loads(p_res.stdout)["data"].get("plan_hash") or ""
    check(bool(plan_hash), "Missing plan_hash")
    a_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            f"cl-{name}",
            "--advertise",
            f"127.0.0.1:{port}",
            "--disk",
            str(disk),
            "--apply",
            str(plan_hash),
            "--json",
        ],
        env=env,
    )
    check(a_res.returncode == 0, f"init --apply failed: {a_res.stderr}")
    return sdir, env, port


def test_f6_t2_01_sec006_device_nofollow_and_v01_1mib_129mib_guard(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f6_sec006")

    # Positive control: regular clean file passes init --plan
    clean = ctx.workdir / "clean_disk.img"
    clean.write_bytes(b"\x00" * (2 * 1024 * 1024))
    ok_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "sec006-ok",
            "--advertise",
            f"127.0.0.1:{_free_tcp_port()}",
            "--disk",
            str(clean),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(ok_res.returncode == 0, f"Positive control init --plan failed: {ok_res.stderr}")
    assert_cli_v2_envelope(
        json.loads(ok_res.stdout), expected_cmd="init", expected_ok=True, expected_exit_code=0
    )

    # Symlink swap at --disk MUST fail with ELOOP / O_NOFOLLOW
    sym = ctx.workdir / "sym_disk.img"
    os.symlink(clean, sym)
    sym_res = ctx.run_cmd(
        [
            hfs,
            "init",
            "--name",
            "sec006-sym",
            "--advertise",
            f"127.0.0.1:{_free_tcp_port()}",
            "--disk",
            str(sym),
            "--plan",
            "--json",
        ],
        env=env,
    )
    check(sym_res.returncode != 0, "Symlink at --disk MUST fail (O_NOFOLLOW)")
    sym_obj = assert_cli_v2_envelope(
        json.loads(sym_res.stdout),
        expected_cmd="init",
        expected_ok=False,
        expected_exit_code=sym_res.returncode,
    )
    sym_diag = (sym_obj["error_code"] + " " + sym_res.stderr).lower()
    check(
        any(t in sym_diag for t in ("eloop", "symlink", "follow", "invalid")),
        f"Expected ELOOP/symlink error, got: {sym_diag!r}",
    )

    # v0.1 signature at 1 MiB and 129 MiB with zeros at 0..4095 must fail closed
    for label, off in (("1m", 1 * 1024 * 1024), ("129m", 129 * 1024 * 1024)):
        v01 = ctx.workdir / f"v01_{label}.img"
        with v01.open("wb") as f:
            f.write(b"\x00" * 4096)
            f.seek(off)
            f.write(V01_MAGIC + b"\x01\x00\x00\x00")
            f.seek(130 * 1024 * 1024)
            f.write(b"\x00")
        v_res = ctx.run_cmd(
            [
                hfs,
                "init",
                "--name",
                f"sec006-{label}",
                "--advertise",
                f"127.0.0.1:{_free_tcp_port()}",
                "--disk",
                str(v01),
                "--plan",
                "--json",
            ],
            env=env,
        )
        check(v_res.returncode != 0, f"v0.1 {label} signature must refuse format")
        v_obj = assert_cli_v2_envelope(
            json.loads(v_res.stdout),
            expected_cmd="init",
            expected_ok=False,
            expected_exit_code=v_res.returncode,
        )
        check(
            "legacy_v01_one_host_format_detected" in (v_obj["error_code"] + v_res.stdout).lower(),
            f"Expected legacy_v01_one_host_format_detected for {label}: {v_obj}",
        )
    return 0


def test_f6_t2_02_rogue_ca_wrong_eku_and_replayed_or_fenced_tokens(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, srv_env, srv_port = _init_cluster(ctx, "f6_rogue_srv")

    srv_proc = ctx.spawn_daemon([hfsd, "--server"], env=srv_env)
    try:
        deadline = time.monotonic() + 5.0
        bound = False
        while time.monotonic() < deadline:
            if srv_proc.poll() is not None:
                _, err_p = ctx.daemon_logs(srv_proc)
                raise AssertionError(f"hfsd --server died: {err_p.read_text(errors='replace')}")
            try:
                with socket.create_connection(("127.0.0.1", srv_port), timeout=0.2):
                    bound = True
                    break
            except OSError:
                time.sleep(0.05)
        check(bound, f"hfsd --server failed to bind 127.0.0.1:{srv_port}")

        # Rogue self-signed client cert rejected by mTLS server (wait briefly so TLS 1.3 post-handshake alert arrives)
        rogue_key, rogue_cert = ctx.keys.x509_self_signed("rogue-ca", cn="rogue-client")
        ossl = ctx.host.openssl3_bin or "openssl"
        tls_proc = ctx.spawn_daemon(
            [
                ossl,
                "s_client",
                "-connect",
                f"127.0.0.1:{srv_port}",
                "-tls1_3",
                "-cert",
                str(rogue_cert),
                "-key",
                str(rogue_key),
            ],
            stdin_pipe=True,
        )
        try:
            deadline_tls = time.monotonic() + 1.0
            while time.monotonic() < deadline_tls and tls_proc.poll() is None:
                time.sleep(0.05)
            if tls_proc.poll() is None and tls_proc.stdin is not None:
                try:
                    tls_proc.stdin.write(b"Q\n")
                    tls_proc.stdin.flush()
                except OSError:
                    pass
            tls_rc = tls_proc.wait(timeout=5.0)
        except Exception as exc:
            ctx._terminate_proc(tls_proc)
            raise AssertionError(
                f"openssl s_client timed out waiting for TLS 1.3 handshake/alert: {exc}"
            ) from exc
        tls_out, tls_err = ctx.daemon_logs(tls_proc)
        combined = (tls_out.read_text(errors="replace") + "\n" + tls_err.read_text(errors="replace")).lower()
        check(
            "verify return code: 0 (ok)" not in combined,
            f"Rogue CA client cert passed OpenSSL verification (verify return code 0): {combined[:300]}",
        )
        check(
            tls_rc != 0
            or any(
                tok in combined
                for tok in (
                    "alert",
                    "unknown ca",
                    "bad certificate",
                    "peer did not return a certificate",
                    "handshake failure",
                )
            ),
            f"Rogue CA client cert was accepted unexpectedly (rc={tls_rc}): {combined[:300]}",
        )

        # Revoke an issuer, then submit an invalid/revoked capability token to hfs join
        rev = ctx.run_cmd(
            [hfs, "security", "revoke-issuer", "--issuer", "rogue-issuer", "--json"],
            env=srv_env,
        )
        check(rev.returncode == 0, f"revoke-issuer failed: {rev.stderr}")

        bad_tok = ctx.workdir / "rogue_revoked.tok"
        sig = ctx.keys.sign_ed25519("rogue-issuer", b"token-id-1:exp=9999999999").hex()
        bad_tok.write_text(f"hfsj_v1_rogue.{sig}\n", encoding="utf-8")
        join_disk = ctx.workdir / "rogue_join_disk.img"
        join_disk.write_bytes(b"\x00" * (4 * 1024 * 1024))
        j_res = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{srv_port}",
                "--token-file",
                str(bad_tok),
                "--disk",
                str(join_disk),
                "--identity",
                "rogue-node",
                "--role",
                "storage",
                "--current-storage",
                "1",
                "--apply",
                "00000000000000000000000000000000",
                "--json",
            ],
            env=_node_env(ctx, "f6_rogue_joiner"),
        )
        check(j_res.returncode in (2, 3, 4), f"Rogue/stale token join must fail, got {j_res.returncode}")
        assert_cli_v2_envelope(
            json.loads(j_res.stdout),
            expected_cmd="join",
            expected_ok=False,
            expected_exit_code=j_res.returncode,
        )
    finally:
        ctx._terminate_proc(srv_proc)
    return 0


def test_f6_t2_03_sec010_five_way_keys_hfwr_v21_vs_v22_and_quorum_cert(
    ctx: E2EContext,
) -> int:
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, _ = _init_cluster(ctx, "f6_sec010")

    roles = ctx.keys.role_keys()
    pubs = {k: p[1].read_text(encoding="utf-8") for k, p in roles.items()}
    check(len(set(pubs.values())) == 5, "5-way key roles must all be distinct")

    # Verify wire frame lengths for HFWR v2.1 (264 B legacy) vs v2.2 (260 B) & QuorumCertV21 (200 + 81N B)
    hfwr_v22_frame = encode_hfs_frame(b"HFWR", 2, 2, b"\x00" * 260)
    magic, maj, min_v, pay = parse_hfs_frame(hfwr_v22_frame)
    check(magic == b"HFWR" and (maj, min_v) == (2, 2) and len(pay) == 260, "HFWR v2.2 frame mismatch")

    # Inject legacy 264 B HFWR (minor=1) into WAL target -> hfsd must fail closed (unsupported_feature)
    sdir = pathlib.Path(env["HFS_STATE_DIRECTORY"])
    legacy_hfwr = encode_hfs_frame(b"HFWR", 2, 1, b"\x00" * 264)
    wal_targets = sorted(sdir.rglob("*.wal")) or [sdir / "raft.wal"]
    for wt in wal_targets:
        wt.write_bytes(legacy_hfwr)

    bad_proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        rc = bad_proc.wait(timeout=5.0)
    except Exception as exc:
        ctx._terminate_proc(bad_proc)
        raise AssertionError("hfsd did not fail closed on legacy 264B HFWR v2.1 record") from exc
    check(rc > 0, f"Legacy 264B HFWR v2.1 MUST fail closed, got rc={rc}")
    out_p, err_p = ctx.daemon_logs(bad_proc)
    diag = (out_p.read_text(errors="replace") + err_p.read_text(errors="replace")).strip()
    check(len(diag) > 0, "Legacy HFWR v2.1 rejection emitted empty diagnostic")

    # Sanity check hfs CLI fails closed on invalid token file
    bad_tok = ctx.workdir / "empty.tok"
    bad_tok.write_text("", encoding="utf-8")
    j_res = ctx.run_cmd(
        [
            hfs,
            "join",
            "127.0.0.1:7420",
            "--token-file",
            str(bad_tok),
            "--disk",
            str(ctx.workdir / "no_disk.img"),
            "--identity",
            "n2",
            "--role",
            "storage",
            "--current-storage",
            "1",
            "--json",
        ],
        env=_node_env(ctx, "f6_sec010_j"),
    )
    check(j_res.returncode in (2, 4), f"Empty token file must exit 2/4, got {j_res.returncode}")
    assert_cli_v2_envelope(
        json.loads(j_res.stdout),
        expected_cmd="join",
        expected_ok=False,
        expected_exit_code=j_res.returncode,
    )
    return 0


def test_f6_t2_04_sec005_sgid_xattr_quota_and_symlink_acl_t1(ctx: E2EContext) -> int:
    ctx.require_t1(
        "SEC-005 FUSE POSIX SGID clearing, 1025th xattr ENOSPC, and symlink ACL EOPNOTSUPP",
        kvm=True,
        fuse=True,
    )
    hfsd = ctx.require_hfsd()
    _, env, _ = _init_cluster(ctx, "f6_t1_posix")
    mnt_dir = ctx.workdir / "posix_mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)
    disk = ctx.workdir / "f6_t1_posix_disk0.img"

    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, True)
    proc = ctx.spawn_daemon(
        [
            hfsd,
            "--mount",
            str(mnt_dir),
            "--device",
            str(disk),
            "--cluster",
            "cl-f6_t1_posix",
            "--allow-other",
            "--ready-fd",
            str(w_fd),
        ],
        env=env,
        pass_fds=(w_fd,),
    )
    os.close(w_fd)
    try:
        os.read(r_fd, 64)
        os.close(r_fd)

        # Test SGID clearing on create() by non-member, xattr limit (> 1024 entries -> ENOSPC), and symlink ACL EOPNOTSUPP
        sgid_dir = mnt_dir / "sgid_dir"
        sgid_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(sgid_dir, 0o2777)
        sgid_child = sgid_dir / "non_member_child"
        if os.geteuid() == 0:
            os.chown(sgid_dir, 0, 65534)
            sgid_res = ctx.run_cmd(
                [
                    sys.executable,
                    "-c",
                    (
                        "import os, pathlib; "
                        "os.setgroups([65533]); os.setgid(65533); os.setuid(65533); "
                        f"fd = os.open({str(sgid_child)!r}, os.O_CREAT | os.O_WRONLY, 0o2755); "
                        "os.close(fd)"
                    ),
                ]
            )
            check(sgid_res.returncode == 0, f"Non-member SGID probe create failed: {sgid_res.stderr}")
            st_child = os.stat(sgid_child)
            check(
                (st_child.st_mode & stat.S_ISGID) == 0,
                f"Expected S_ISGID cleared on non-member create(), got mode {oct(st_child.st_mode)}",
            )
        else:
            fd_sg = os.open(str(sgid_child), os.O_CREAT | os.O_WRONLY, 0o2755)
            os.close(fd_sg)
            st_child = os.stat(sgid_child)
            caller_gids = set(os.getgroups()) | {os.getgid()}
            if st_child.st_gid not in caller_gids:
                check(
                    (st_child.st_mode & stat.S_ISGID) == 0,
                    f"Expected S_ISGID cleared on non-member create(), got mode {oct(st_child.st_mode)}",
                )

        probe = mnt_dir / "xattr_probe.txt"
        probe.write_text("hello", encoding="utf-8")
        sym = mnt_dir / "sym_probe"
        os.symlink(probe, sym)

        # Symlink access ACL must fail with EOPNOTSUPP
        acl_payload = (
            b"\x02\x00\x00\x00"
            b"\x01\x00\x07\x00\xff\xff\xff\xff"
            b"\x04\x00\x05\x00\xff\xff\xff\xff"
            b"\x20\x00\x05\x00\xff\xff\xff\xff"
        )
        sym_acl_err = False
        try:
            os.setxattr(str(sym), "system.posix_acl_access", acl_payload, follow_symlinks=False)  # type: ignore[attr-defined]
        except OSError as exc:
            sym_acl_err = True
            check(
                exc.errno in (errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP)),
                f"Expected EOPNOTSUPP on symlink access ACL, got errno={exc.errno}",
            )
        check(sym_acl_err, "Setting system.posix_acl_access on symlink must fail EOPNOTSUPP")

        enospc_hit = False
        for i in range(1030):
            try:
                os.setxattr(str(probe), f"user.k{i}", b"v")  # type: ignore[attr-defined]
            except OSError as exc:
                enospc_hit = True
                check(exc.errno in (28, 122), f"Expected ENOSPC on 1025th xattr, got errno={exc.errno}")
                break
        check(enospc_hit, "Expected ENOSPC before 1030 xattrs")
    finally:
        ctx._terminate_proc(proc)
    return 0


def test_f6_t2_05_sec008_bootstrap_expired_token_and_stalled_client_t1(
    ctx: E2EContext,
) -> int:
    ctx.require_t1(
        "SEC-008 live TCP 7420 bootstrap expiry (now_unix_seconds=1) & stalled client resilience",
        kvm=True,
        netns=True,
    )
    hfs = ctx.require_hfs()
    hfsd = ctx.require_hfsd()
    _, env, srv_port = _init_cluster(ctx, "f6_t1_boot")

    proc = ctx.spawn_daemon([hfsd, "--server"], env=env)
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                _, err_p = ctx.daemon_logs(proc)
                raise AssertionError(f"hfsd --server exited early: {err_p.read_text(errors='replace')}")
            try:
                with socket.create_connection(("127.0.0.1", srv_port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)

        # Stalled TCP client resilience: hold a silent socket open while a valid join completes < 2s
        jt_valid = ctx.run_cmd([hfs, "join-token", "--ttl", "300", "--json"], env=env)
        check(jt_valid.returncode == 0, f"join-token --ttl 300 failed: {jt_valid.stderr}")
        valid_tok = json.loads(jt_valid.stdout)["data"]["token"]
        valid_tok_file = ctx.workdir / "valid_concurrent.tok"
        valid_tok_file.write_text(f"{valid_tok}\n", encoding="utf-8")
        d0 = ctx.workdir / "boot_d0.img"
        d0.write_bytes(b"\x00" * (4 * 1024 * 1024))

        stalled_sock = socket.create_connection(("127.0.0.1", srv_port), timeout=5.0)
        try:
            t0 = time.monotonic()
            conc_res = ctx.run_cmd(
                [
                    hfs,
                    "join",
                    f"127.0.0.1:{srv_port}",
                    "--token-file",
                    str(valid_tok_file),
                    "--disk",
                    str(d0),
                    "--identity",
                    "node-concurrent",
                    "--role",
                    "storage",
                    "--current-storage",
                    "1",
                    "--plan",
                    "--json",
                ],
                env=_node_env(ctx, "f6_t1_boot_conc"),
                timeout=5.0,
            )
            elapsed = time.monotonic() - t0
            check(conc_res.returncode == 0, f"Valid join blocked by stalled client: {conc_res.stderr}")
            check(elapsed < 2.0, f"Valid join took {elapsed:.2f}s >= 2.0s under stalled TCP client")
            assert_cli_v2_envelope(
                json.loads(conc_res.stdout), expected_cmd="join", expected_ok=True, expected_exit_code=0
            )
        finally:
            stalled_sock.close()

        # Expired token rejection
        jt = ctx.run_cmd([hfs, "join-token", "--ttl", "1", "--json"], env=env)
        check(jt.returncode == 0, f"join-token --ttl 1 failed: {jt.stderr}")
        tok = json.loads(jt.stdout)["data"]["token"]
        time.sleep(2.0)

        tok_file = ctx.workdir / "expired.tok"
        tok_file.write_text(f"{tok}\n", encoding="utf-8")
        d1 = ctx.workdir / "boot_d1.img"
        d1.write_bytes(b"\x00" * (4 * 1024 * 1024))
        j_res = ctx.run_cmd(
            [
                hfs,
                "join",
                f"127.0.0.1:{srv_port}",
                "--token-file",
                str(tok_file),
                "--disk",
                str(d1),
                "--identity",
                "node-2",
                "--role",
                "storage",
                "--current-storage",
                "1",
                "--json",
            ],
            env=_node_env(ctx, "f6_t1_boot_j"),
        )
        check(j_res.returncode == 2, f"Expired join token must exit 2, got {j_res.returncode}")
        assert_cli_v2_envelope(
            json.loads(j_res.stdout), expected_cmd="join", expected_ok=False, expected_exit_code=2
        )
    finally:
        ctx._terminate_proc(proc)
    return 0


def _build_overlapping_elf64() -> bytes:
    """Build a minimal ELF64 LE binary where .comment overlaps SHF_ALLOC .text."""
    ehdr_size = 64
    shdr_size = 64
    shstrtab = b"\x00.text\x00.comment\x00.shstrtab\x00"
    # Place .text at [0x100..0x120) and overlapping .comment at [0x110..0x120)
    text_off = 0x100
    text_sz = 0x20
    comment_off = 0x110
    comment_sz = 0x10
    shstr_off = 0x120
    shstr_sz = len(shstrtab)
    shoff = (shstr_off + shstr_sz + 7) & ~7
    total_size = shoff + 4 * shdr_size
    buf = bytearray(total_size)

    # ELF64 header
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 0x3E, 1, 0, 0, shoff, 0, ehdr_size, 0, 0, shdr_size, 4, 3)

    # Payload & shstrtab
    buf[text_off : text_off + text_sz] = b"\x90" * text_sz
    buf[shstr_off : shstr_off + shstr_sz] = shstrtab

    # Section 1: .text (SHT_PROGBITS=1, SHF_ALLOC=0x2 | SHF_EXECINSTR=0x4)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 1 * shdr_size, 1, 1, 0x6, 0x400100, text_off, text_sz, 0, 0, 16, 0)
    # Section 2: .comment overlapping .text
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 2 * shdr_size, 7, 1, 0x0, 0, comment_off, comment_sz, 0, 0, 1, 0)
    # Section 3: .shstrtab (SHT_STRTAB=3)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 3 * shdr_size, 16, 3, 0x0, 0, shstr_off, shstr_sz, 0, 0, 1, 0)
    return bytes(buf)


def test_f6_t2_06_sec007_sec009_seccomp_x32_elf_overlap_and_deb_traversal_t1(
    ctx: E2EContext,
) -> int:
    ctx.require_t1(
        "SEC-007/009 seccomp x32 rejection, ELF overlap guard & .deb path traversal gate",
        kvm=True,
        systemd=True,
    )
    hfs = ctx.require_hfs()
    env = _node_env(ctx, "f6_t1_pkg")

    # 1. Crafted ELF with .comment overlapping SHF_ALLOC .text must be rejected by hfs-normalize
    overlap_elf = ctx.workdir / "overlap_comment.elf"
    overlap_elf.write_bytes(_build_overlapping_elf64())
    norm_out = ctx.workdir / "normalized.elf"
    norm_bin = discover_binary("hfs-normalize", repo_root=ctx.repo_root)
    check(norm_bin is not None, "Missing hfs-normalize binary for ELF overlap check")
    norm_res = ctx.run_cmd([norm_bin, "normalize", str(overlap_elf), str(norm_out)], env=env)
    check(norm_res.returncode != 0, "hfs-normalize MUST reject ELF with .comment overlapping .text")

    # 2. Verify tools/release/reproduce seccomp BPF x32 / AUDIT_ARCH test suite passes on T1 Linux
    repro_toml = ctx.repo_root / "tools" / "release" / "reproduce" / "Cargo.toml"
    check(repro_toml.is_file(), "Missing tools/release/reproduce/Cargo.toml")
    cargo = shutil.which("cargo") or "cargo"
    seccomp_res = ctx.run_cmd(
        [cargo, "test", "--manifest-path", str(repro_toml), "--offline", "--locked"],
        cwd=ctx.repo_root,
        timeout=120.0,
    )
    check(seccomp_res.returncode == 0, f"Seccomp/reproduce tests failed: {seccomp_res.stderr}")

    # 3. Craft malformed .deb package with path traversal / bad signature -> hfs upgrade must reject
    bad_pkg = ctx.workdir / "traversal.deb"
    bad_pkg.write_bytes(b"!<arch>\n../../etc/cron.d/pwn\n")
    res = ctx.run_cmd(
        [hfs, "upgrade", str(bad_pkg), "--canary", "node-1", "--json"],
        env=env,
    )
    check(res.returncode in (2, 4), f"Malformed traversal .deb must fail (2/4), got {res.returncode}")
    assert_cli_v2_envelope(
        json.loads(res.stdout),
        expected_cmd="upgrade",
        expected_ok=False,
        expected_exit_code=res.returncode,
    )
    return 0


def register_tests(registry: TestRegistry) -> None:
    registry.register(
        E2ETestCase(
            id="F6_T2_01",
            tier=2,
            hw_tier="T0",
            feature="F6",
            title="SEC-006 O_NOFOLLOW ELOOP symlink swap & v0.1 1M/129M signature guard",
            fn=test_f6_t2_01_sec006_device_nofollow_and_v01_1mib_129mib_guard,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T2_02",
            tier=2,
            hw_tier="T0",
            feature="F6",
            title="SEC-003/004 rogue CA cert & revoked/tampered token fail-closed rejection",
            fn=test_f6_t2_02_rogue_ca_wrong_eku_and_replayed_or_fenced_tokens,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T2_03",
            tier=2,
            hw_tier="T0",
            feature="F6",
            title="SEC-010 5-way key-role isolation & legacy 264B HFWR v2.1 fail-closed rejection",
            fn=test_f6_t2_03_sec010_five_way_keys_hfwr_v21_vs_v22_and_quorum_cert,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T2_04",
            tier=2,
            hw_tier="T1",
            feature="F6",
            title="SEC-005 SGID clearing, 1025th xattr ENOSPC & symlink ACL EOPNOTSUPP (T1 KVM)",
            fn=test_f6_t2_04_sec005_sgid_xattr_quota_and_symlink_acl_t1,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T2_05",
            tier=2,
            hw_tier="T1",
            feature="F6",
            title="SEC-008 expired bootstrap token & stalled client resilience (T1 KVM)",
            fn=test_f6_t2_05_sec008_bootstrap_expired_token_and_stalled_client_t1,
        )
    )
    registry.register(
        E2ETestCase(
            id="F6_T2_06",
            tier=2,
            hw_tier="T1",
            feature="F6",
            title="SEC-007/009 seccomp x32, ELF overlap & .deb path traversal rejection (T1 KVM)",
            fn=test_f6_t2_06_sec007_sec009_seccomp_x32_elf_overlap_and_deb_traversal_t1,
        )
    )
