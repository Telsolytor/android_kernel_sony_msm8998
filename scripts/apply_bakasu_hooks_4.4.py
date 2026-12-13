#!/usr/bin/env python3
"""Inject mandatory BakaSU Manual Hooks for Linux 4.4 Non-GKI kernels."""

import re
import sys
from pathlib import Path


def patch_once(path: Path, marker: str, pattern: str, replacement: str, desc: str) -> None:
    text = path.read_text(encoding="utf-8")
    if marker in text:
        print(f"[SKIP] {path.name}: {desc} already present")
        return
    new_text, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE | re.DOTALL)
    if count != 1:
        raise RuntimeError(f"[FAIL] {path}: could not match pattern for '{desc}' (matched {count})")
    path.write_text(new_text, encoding="utf-8")
    print(f"[OK]   {path.name}: injected {desc}")


def patch_fs_stat(kroot: Path) -> None:
    p = kroot / "fs/stat.c"
    # 1. Extern declarations before newfstatat
    patch_once(
        p,
        "ksu_handle_newfstat_ret",
        r"(#if !defined\(__ARCH_WANT_STAT64\) \|\| defined\(__ARCH_WANT_SYS_NEWFSTATAT\))",
        (
            "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
            "__attribute__((hot))\n"
            "extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);\n"
            "extern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);\n"
            "#if defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_COMPAT_STAT64)\n"
            "extern void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **statbuf_ptr);\n"
            "#endif\n"
            "#endif\n\n\\1"
        ),
        "extern declarations",
    )
    # 2. newfstatat hook
    patch_once(
        p,
        "ksu_handle_stat(&dfd, &filename, &flag);",
        r"(SYSCALL_DEFINE4\(newfstatat,.*?int error;\s*\n)",
        r"\1#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_stat(&dfd, &filename, &flag);\n#endif\n",
        "newfstatat hook",
    )
    # 3. newfstat return hook
    patch_once(
        p,
        "ksu_handle_newfstat_ret(&fd, &statbuf);",
        r"(SYSCALL_DEFINE2\(newfstat,.*?error = cp_new_stat\(&stat, statbuf\);\s*\n)",
        r"\1#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_newfstat_ret(&fd, &statbuf);\n#endif\n",
        "newfstat return hook",
    )
    # 4. fstatat64 & fstat64 (32-bit compat) if present
    text = p.read_text(encoding="utf-8")
    if "SYSCALL_DEFINE4(fstatat64," in text and "/* 32-bit fstatat64 */" not in text:
        patch_once(
            p,
            "/* 32-bit fstatat64 */",
            r"(SYSCALL_DEFINE4\(fstatat64,.*?int error;\s*\n)",
            r"\1#ifdef CONFIG_KSU_MANUAL_HOOK /* 32-bit fstatat64 */\n\tksu_handle_stat(&dfd, &filename, &flag);\n#endif\n",
            "fstatat64 hook",
        )
    if "SYSCALL_DEFINE2(fstat64," in text and "ksu_handle_fstat64_ret(&fd, &statbuf);" not in text:
        patch_once(
            p,
            "ksu_handle_fstat64_ret(&fd, &statbuf);",
            r"(SYSCALL_DEFINE2\(fstat64,.*?error = cp_new_stat64\(&stat, statbuf\);\s*\n)",
            r"\1#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_fstat64_ret(&fd, &statbuf);\n#endif\n",
            "fstat64 return hook",
        )


def patch_fs_exec(kroot: Path) -> None:
    p = kroot / "fs/exec.c"
    patch_once(
        p,
        "ksu_handle_post_execveat",
        r"(static int do_execveat_common\()",
        (
            "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
            "__attribute__((hot))\n"
            "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,\n"
            "                               void *argv, void *envp, int *flags);\n"
            "__attribute__((hot))\n"
            "extern int ksu_handle_post_execveat(int *fd, struct filename **filename_ptr,\n"
            "                                    void *argv, void *envp, int *flags, int *retval);\n"
            "#endif\n\n\\1"
        ),
        "execveat extern declarations",
    )
    patch_once(
        p,
        "ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);",
        r"(static int do_execveat_common\(.*?int retval;\s*\n)",
        r"\1#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n#endif\n",
        "do_execveat_common pre-hook",
    )
    patch_once(
        p,
        "ksu_handle_post_execveat(&fd, &filename, &argv, &envp, &flags, &retval);",
        r"(out_ret:\s*\n)",
        r"\1#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_post_execveat(&fd, &filename, &argv, &envp, &flags, &retval);\n#endif\n",
        "do_execveat_common post-hook",
    )


def patch_fs_open(kroot: Path) -> None:
    p = kroot / "fs/open.c"
    patch_once(
        p,
        "ksu_handle_faccessat",
        r"(SYSCALL_DEFINE3\(faccessat,)",
        (
            "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
            "__attribute__((hot))\n"
            "extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,\n"
            "                                int *mode, int *flags);\n"
            "#endif\n\n\\1"
        ),
        "faccessat extern declaration",
    )
    patch_once(
        p,
        "ksu_handle_faccessat(&dfd, &filename, &mode, NULL);",
        r"(SYSCALL_DEFINE3\(faccessat,.*?unsigned int lookup_flags = LOOKUP_FOLLOW;\s*\n)",
        r"\1#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n#endif\n",
        "faccessat hook",
    )


def patch_kernel_reboot(kroot: Path) -> None:
    p = kroot / "kernel/reboot.c"
    patch_once(
        p,
        "ksu_handle_sys_reboot",
        r"(SYSCALL_DEFINE4\(reboot,)",
        (
            "#ifdef CONFIG_KSU_MANUAL_HOOK\n"
            "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);\n"
            "#endif\n\n\\1"
        ),
        "sys_reboot extern declaration",
    )
    patch_once(
        p,
        "ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);",
        r"(SYSCALL_DEFINE4\(reboot,.*?int ret = 0;\s*\n)",
        r"\1#ifdef CONFIG_KSU_MANUAL_HOOK\n\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n#endif\n",
        "sys_reboot hook",
    )


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(f"Usage: {sys.argv[0]} <kernel_root>")
    kroot = Path(sys.argv[1]).resolve()
    patch_fs_stat(kroot)
    patch_fs_exec(kroot)
    patch_fs_open(kroot)
    patch_kernel_reboot(kroot)
    print("[DONE] All mandatory BakaSU 4.4 Manual Hooks applied.")


if __name__ == "__main__":
    main()