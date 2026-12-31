#!/usr/bin/env python3
"""Generate JNI function index tables from Android NDK / AOSP jni.h.

Usage:
    curl -sL "https://android.googlesource.com/platform/libnativehelper/+/refs/heads/main/include_jni/jni.h?format=TEXT" \
      | base64 -d > jni.h
    python gen_jni_table.py jni.h > jni_table.txt

Output: one line per JNINativeInterface slot: "<index> <name>"
(including reserved0..3), matching the layout used by Unicorn fake JNIEnv.
"""
import re
import sys


def parse_struct(src, struct_name):
    m = re.search(r'struct\s+' + struct_name + r'\s*\{(.*?)\n\};', src, re.S)
    if not m:
        raise SystemExit(f'{struct_name} not found')
    body = re.sub(r'/\*.*?\*/', '', m.group(1), flags=re.S)
    decls = [d.strip() for d in ' '.join(body.split('\n')).split(';') if d.strip()]
    names = []
    for d in decls:
        mm = re.search(r'\(\*\s*(\w+)\)', d)
        if mm:
            names.append(mm.group(1))
        else:
            mm = re.search(r'(\w+)\s*$', d)
            names.append(mm.group(1) if mm else d)
    return names


def main():
    src = open(sys.argv[1] if len(sys.argv) > 1 else 'jni.h', encoding='utf-8', errors='replace').read()
    native = parse_struct(src, 'JNINativeInterface')
    for i, n in enumerate(native):
        print(i, n)
    invoke = parse_struct(src, 'JNIInvokeInterface')
    # JNIInvokeInterface has 3 reserved then Destroy/Attach/Detach/GetEnv/AttachAsDaemon
    print('# JNIInvokeInterface:', list(enumerate(invoke)), file=sys.stderr)


if __name__ == '__main__':
    main()
