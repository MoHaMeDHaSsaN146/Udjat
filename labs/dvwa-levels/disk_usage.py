"""Measure real directory sizes on a drive, reporting each as it finishes.

du through the MSYS layer stats every file through a translation layer and took
>14 minutes for 278 GB. os.scandir keeps the stat in the native handle, and
printing per directory means the biggest offenders surface immediately instead
of after the whole sweep.
"""
import os
import sys
import time


def size_of(path):
    total = 0
    files = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            total += e.stat(follow_symlinks=False).st_size
                            files += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total, files


def main(root):
    entries = []
    with os.scandir(root) as it:
        for e in it:
            if e.is_dir(follow_symlinks=False):
                entries.append(e.path)
    results = []
    for i, p in enumerate(entries, 1):
        t0 = time.time()
        b, n = size_of(p)
        results.append((b, n, os.path.basename(p)))
        print(f"[{i}/{len(entries)}] {b/2**30:9.2f} GB  {n:8d} files  "
              f"{os.path.basename(p)}  ({time.time()-t0:.1f}s)", flush=True)
    print("\n=== sorted ===", flush=True)
    for b, n, name in sorted(results, reverse=True):
        if b > 0:
            print(f"{b/2**30:9.2f} GB  {n:8d} files  {name}", flush=True)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "D:\\")
