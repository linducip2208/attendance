"""Inject NDK libc++_shared.so into a cargo-apk APK and re-sign (debug).
Skia (Slint renderer) links libc++_shared from the NDK, which cargo-apk
does not bundle automatically. Usage:
  python scripts/fix_apk_libcxx.py <input.apk> <arch: x86_64|arm64-v8a> <output.apk>
"""
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

SDK = Path(r"D:\sdk")
BT = SDK / "build-tools" / "36.1.0"
NDK_LIB = SDK / "ndk" / "28.2.13676358" / "toolchains" / "llvm" / "prebuilt" / "windows-x86_64" / "sysroot" / "usr" / "lib"
ABI = {"x86_64": "x86_64-linux-android", "arm64-v8a": "aarch64-linux-android"}
KEYSTORE = Path(r"C:\k6run\ag-debug.keystore")


def run(*cmd: str) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True)


def main() -> None:
    src, arch, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    libcxx = NDK_LIB / ABI[arch] / "libc++_shared.so"
    assert libcxx.exists(), f"missing {libcxx}"
    tmp = Path(tempfile.mkdtemp())
    with zipfile.ZipFile(src) as z:
        z.extractall(tmp)
    (tmp / "lib" / arch).mkdir(parents=True, exist_ok=True)
    shutil.copy2(libcxx, tmp / "lib" / arch / "libc++_shared.so")
    unsigned = tmp / "unsigned.apk"
    # Re-zip preserving STORED .so entries (uncompressed, page-aligned by zipalign).
    with zipfile.ZipFile(unsigned, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for f in sorted(tmp.rglob("*")):
            if f.is_file() and f != unsigned:
                arc = f.relative_to(tmp).as_posix()
                if arc.endswith(".so"):
                    z.write(f, arc, compress_type=zipfile.ZIP_STORED)
                else:
                    z.write(f, arc)
    run(str(BT / "zipalign.exe"), "-p", "-f", "4", str(unsigned), dst)
    run(
        str(BT / "apksigner.bat"),
        "sign",
        "--ks", str(KEYSTORE),
        "--ks-pass", "pass:android",
        "--ks-key-alias", "androiddebugkey",
        "--key-pass", "pass:android",
        "--out", dst, dst,
    )
    print("signed:", dst)


if __name__ == "__main__":
    main()
