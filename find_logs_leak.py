#!/usr/bin/env python3
"""
find_log_leaks.py

Scan an apktool-decompiled directory for logging calls and sensitive keywords
to find things that can appear in adb logcat.

Usage:
    python3 find_log_leaks.py /path/to/decompiled_apk -o results.csv

Outputs:
 - Prints summary to stdout
 - Optionally writes CSV (file, line_no, match_type, snippet, severity, reason)
"""

import os
import re
import argparse
import csv
from pathlib import Path

# --- Patterns --------------------------------------------------------------
LOGGING_PATTERN = re.compile(
    r'\b(?:Log\.(?:d|e|i|w|v|wtf)|Timber\.(?:d|e|i|w|v|tag)|System\.out\.println|'
    r'System\.err\.println|printStackTrace|HttpLoggingInterceptor|Console\.log|console\.log|'
    r'Crashlytics\.log|FirebaseCrashlytics\.log|android.util.Log)\b'
)

HTTP_LOGGING_INTERCEPTOR = re.compile(r'HttpLoggingInterceptor', re.I)
LEVEL_BODY = re.compile(r'Level\.BODY', re.I)

SENSITIVE_KEYWORDS = re.compile(
    r'\b(?:token|auth|bearer|password|passwd|pwd|secret|apikey|api_key|client_secret|'
    r'jwt|session|cookie|ssn|creditcard|ccnum|cardnumber|authorization)\b',
    re.I
)

DEBUG_FLAGS = re.compile(r'\b(BuildConfig\.DEBUG|android:debuggable|debuggable=true)\b', re.I)

# File extensions to inspect (text-based)
TARGET_EXTS = {'.smali', '.java', '.xml', '.kt', '.gradle', '.pro', '.txt', '.properties', '.json'}

# --- Helpers ---------------------------------------------------------------
def iter_files(root):
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            ext = Path(fn).suffix.lower()
            # include also files without extension (some smali resources)
            if ext in TARGET_EXTS or ext == '' or fn.endswith('.smali'):
                yield os.path.join(dirpath, fn)

def read_text(path):
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read().splitlines()
    except Exception:
        return []

def context_snippet(lines, i, context=2):
    start = max(0, i-context)
    end = min(len(lines), i+context+1)
    return '\n'.join(lines[start:end])

# Determine severity / likely visibility in logcat
def assess_log_visibility(match_type, line_text, nearby_text):
    # High: explicit Log/TImber/System.out etc
    if match_type == 'logging_call':
        # If sensitive keyword present in the logging call/nearby -> high
        if SENSITIVE_KEYWORDS.search(line_text) or SENSITIVE_KEYWORDS.search(nearby_text):
            return 'high', 'Logging call contains sensitive keyword (likely visible in logcat)'
        # If HttpLoggingInterceptor + Level.BODY anywhere -> high (logs bodies)
        if HTTP_LOGGING_INTERCEPTOR.search(nearby_text) and LEVEL_BODY.search(nearby_text):
            return 'high', 'HttpLoggingInterceptor with Level.BODY detected (will log request/response bodies)'
        return 'medium', 'Logging call detected (likely visible in logcat if app runs)'
    elif match_type == 'sensitive_string':
        # Sensitive string present but no logging call nearby
        return 'low', 'Sensitive string found but no direct logging call in vicinity (still worth manual check)'
    elif match_type == 'http_logging_body':
        return 'high', 'HttpLoggingInterceptor with Level.BODY detected (will log bodies)'
    else:
        return 'unknown', 'Needs manual review'

# --- Main scan -------------------------------------------------------------
def scan_dir(root):
    results = []
    counts = {'logging_call':0, 'sensitive_string':0, 'http_logging_body':0, 'debug_flag':0}
    files_checked = 0

    for filepath in iter_files(root):
        lines = read_text(filepath)
        if not lines:
            continue
        files_checked += 1

        joined = '\n'.join(lines)
        # Quick debug flag check (AndroidManifest/res/values/buildconfig)
        if DEBUG_FLAGS.search(joined):
            counts['debug_flag'] += 1
            results.append({
                'file': filepath,
                'line': 0,
                'match_type': 'debug_flag',
                'snippet': 'contains BuildConfig.DEBUG or android:debuggable',
                'severity': 'high',
                'reason': 'App may be debuggable or built with debug flags enabled'
            })

        # HttpLoggingInterceptor + Level.BODY detection (may be across lines)
        if HTTP_LOGGING_INTERCEPTOR.search(joined):
            # check for Level.BODY either nearby in file
            if LEVEL_BODY.search(joined):
                counts['http_logging_body'] += 1
                results.append({
                    'file': filepath,
                    'line': 0,
                    'match_type': 'http_logging_body',
                    'snippet': 'HttpLoggingInterceptor + Level.BODY found in file',
                    'severity': 'high',
                    'reason': 'HTTP logging configured to BODY -> request/response bodies may be logged'
                })

        # line-by-line checks
        for i, line in enumerate(lines, start=1):
            has_log = LOGGING_PATTERN.search(line)
            has_sensitive = SENSITIVE_KEYWORDS.search(line)

            # also check a small nearby window (3 lines before/after)
            context = '\n'.join(lines[max(0,i-3-1): min(len(lines), i+2)])
            if has_log:
                counts['logging_call'] += 1
                severity, reason = assess_log_visibility('logging_call', line, context)
                results.append({
                    'file': filepath,
                    'line': i,
                    'match_type': 'logging_call',
                    'snippet': line.strip(),
                    'severity': severity,
                    'reason': reason
                })
            # If there's a sensitive keyword but no logging on same line or small context,
            # flag it as sensitive_string (hardcoded secret)
            if has_sensitive and not has_log:
                # check if sensitive appears close to a logging call in context
                if LOGGING_PATTERN.search(context):
                    # already captured as logging_call above probably, but ensure captured
                    counts['logging_call'] += 0
                else:
                    counts['sensitive_string'] += 1
                    severity, reason = assess_log_visibility('sensitive_string', line, context)
                    results.append({
                        'file': filepath,
                        'line': i,
                        'match_type': 'sensitive_string',
                        'snippet': line.strip(),
                        'severity': severity,
                        'reason': reason
                    })

    meta = {
        'files_checked': files_checked,
        'totals': counts,
        'matches': len(results)
    }
    return results, meta

# --- CLI / Output ----------------------------------------------------------
def write_csv(results, outpath):
    fieldnames = ['file','line','match_type','snippet','severity','reason']
    with open(outpath, 'w', newline='', encoding='utf-8') as csvf:
        writer = csv.DictWriter(csvf, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow({k: r.get(k, '') for k in fieldnames})

def main():
    ap = argparse.ArgumentParser(description='Find logging and sensitive strings in apktool decompiled dir.')
    ap.add_argument('directory', help='Decompiled apk directory (apktool output)')
    ap.add_argument('-o','--output', help='CSV output file (optional)', default=None)
    args = ap.parse_args()

    root = args.directory
    if not os.path.isdir(root):
        print('Error: directory does not exist:', root)
        return

    print(f'Scanning directory: {root} ...')
    results, meta = scan_dir(root)
    print(f'Files checked: {meta["files_checked"]}')
    print(f'Total matches: {meta["matches"]}')
    print('Breakdown:', meta['totals'])

    # pretty-print top matches (first 30)
    to_show = results[:30]
    if to_show:
        print('\nSample findings (file:line) [match_type] severity - reason')
        for r in to_show:
            print(f'{r["file"]}:{r["line"]} [{r["match_type"]}] {r["severity"]} - {r["reason"]}')
            print('  ->', r['snippet'] if len(r['snippet'])<200 else r['snippet'][:200]+'...')
            print('')

    if args.output:
        write_csv(results, args.output)
        print('CSV written to:', args.output)
    else:
        print('No CSV output requested. Use -o results.csv to save full output.')

if __name__ == '__main__':
    main()
