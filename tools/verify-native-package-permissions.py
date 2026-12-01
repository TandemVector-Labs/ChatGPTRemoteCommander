#!/usr/bin/env python3
"""Read-only inspection of ALL installed DEB tar entry modes.

No extraction, privileged install, archive modification, or trusted-root
grant. A package that would install writable root-owned payloads is denied.
"""
import json
import pathlib
import stat
import os
import subprocess
import sys
import tarfile


def main():
    if len(sys.argv) != 2:
        raise SystemExit("RC012_PACKAGE_PERMISSIONS_ARGS_INVALID")
    file = pathlib.Path(sys.argv[1])
    if not file.is_absolute() or file.suffix != ".deb" or ".." in file.parts:
        raise SystemExit("RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID")
    # NOFOLLOW only protects the leaf: reject aliases in all ancestors too.
    # The validated canonical file, not caller text, selects the archive.
    try:
        canonical = file.resolve(strict=True)
        if canonical != file:
            raise ValueError("ALIAS")
        before = os.lstat(canonical)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size < 4096:
            raise ValueError("UNSAFE_FILE")
        fd = os.open(canonical, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except (OSError, ValueError):
        raise SystemExit("RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID") from None
    try:
        info = os.fstat(fd)
        identity = lambda st: (st.st_dev, st.st_ino, st.st_mode, st.st_nlink,
                               st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if not stat.S_ISREG(info.st_mode) or identity(info) != identity(before) \
                or canonical != file.resolve(strict=True) \
                or identity(info) != identity(os.lstat(canonical)):
            raise SystemExit("RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID")
        proc = subprocess.Popen(
            ["/usr/bin/dpkg-deb", "--fsys-tarfile", f"/proc/self/fd/{fd}"],
            pass_fds=(fd,),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    finally:
        os.close(fd)
    unsafe = []
    total = 0
    seen = set()
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for entry in archive:
                if entry.name in seen:
                    unsafe.append((entry.name, "DUPLICATE"))
                seen.add(entry.name)
                if entry.name in (".", "./"):
                    continue
                if not entry.name.startswith("./") or ".." in pathlib.PurePosixPath(entry.name).parts:
                    unsafe.append((entry.name, "TRAVERSAL"))
                if entry.isfile() or entry.isdir():
                    total += 1
                    if entry.mode & 0o022:
                        unsafe.append((entry.name, "GROUP_OR_WORLD_WRITABLE"))
                if len(unsafe) > 10:
                    break
    finally:
        if unsafe:
            proc.kill()
        status = proc.wait()
    if unsafe or status != 0 or total < 100:
        print(
            json.dumps({
                "code": "RC012_PACKAGE_WRITABLE_OR_UNTRUSTED_CONTENT",
                "filesOrDirsChecked": total,
                "samples": unsafe[:5],
                "archiveProcessed": status == 0,
            }),
            file=sys.stderr,
        )
        raise SystemExit(4)
    print(
        json.dumps({
            "result": "RC012_PACKAGE_CONTENT_PERMISSIONS_PASS",
            "filesAndDirectoriesChecked": total,
            "groupOrWorldWritableEntries": 0,
            "installed": False,
        })
    )


if __name__ == "__main__":
    main()
