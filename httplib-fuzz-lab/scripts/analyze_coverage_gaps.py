#!/usr/bin/env python3
"""Coverage-gap analysis of httplib.h across the upstream cpp-httplib fuzzers.

Pipeline
  1. (optional) --fuzz-seconds N: run a short AFL++ session per target so the
     analysis reflects what the fuzzers *reach*, not just the 15 seed files.
  2. Replay inputs (seed corpus + any AFL++ queue) through out/cov/<target>.
  3. Per target: llvm-profdata merge -> llvm-cov export (JSON + lcov).
     Targets are exported SEPARATELY and combined here in Python: merging
     .profraw files from different binaries makes llvm-cov drop functions whose
     hashes differ between binaries ("mismatched data").
  4. Combine all targets by source location, group functions into parser
     modules, and write docs/COVERAGE_GAP_REPORT.md.

Before/after comparison: fuzz all 7 targets once, then rebuild the report for
the 5 upstream targets only, reusing the same queues (no extra fuzzing):
  scripts/analyze_coverage_gaps.py --targets <all 7> --fuzz-seconds 1800 --jobs 3 \
      --work results/coverage-gap-final --report docs/COVERAGE_GAP_REPORT_AFTER.md
  scripts/analyze_coverage_gaps.py --targets <5 upstream> --reuse-fuzz \
      --work results/coverage-gap-final --report docs/COVERAGE_GAP_REPORT_BEFORE.md

Usage (inside the Docker container, from the repo root):
  scripts/analyze_coverage_gaps.py                       # seeds only
  scripts/analyze_coverage_gaps.py --fuzz-seconds 600    # 10 min per target first
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ["server_fuzzer", "client_fuzzer", "header_parser_fuzzer",
           "url_parser_fuzzer", "multipart_parser_fuzzer"]

# Module classification: first matching rule wins, so specific rules go first.
# Patterns match the demangled, simplified function name.
MODULES: list[tuple[str, str]] = [
    ("Range parser",            r"(?<!_in_)(?<!equal_)[Rr]ange"),
    ("Multipart reader",        r"multipart|FormData|disposition|boundary"),
    ("Chunked / trailers",      r"[Cc]hunk|trailer"),
    ("Compression",             r"compress|gzip|brotli|zstd|encoding_type"),
    ("WebSocket",               r"[Ww]eb[Ss]ocket|ws::|close_payload|is_valid_utf8"),
    ("Client response parser",  r"ClientImpl|Client::|parse_status_line|"
                                r"read_response|redirect|proxy|www_authenticate|"
                                r"sse|SSE|Result::|authorization|credential"),
    ("URI decoder",             r"decode_|encode_|query|is_valid_path|parse_url|"
                                r"from_hex|from_i_to_hex|canonicalize_path|"
                                r"path_component|normalize_target|request_target|"
                                r"params_to"),
    ("Header parser",           r"header|[Ff]ield|parse_accept|media_type|"
                                r"http_date|etag|token|vchar|obs_text|quality|"
                                r"can_compress|content_type|parse_int_in_range"),
    ("Request parser",          r"Server::|parse_request_line|process_request|"
                                r"read_content|dispatch|routing|expect_content|"
                                r"content_length|body|handle_"),
    ("Socket / OS (needs network)", r"[Ss]ocket|connect|bind|listen|ThreadPool|"
                                r"TaskQueue|getaddrinfo|poll|select|if2ip|_ip|"
                                r"mmap|FileStat|file|dir"),
]
OTHER = "Other / utilities"
OUT_OF_SCOPE = {"Socket / OS (needs network)"}

ERROR_PATTERNS = [
    ("throw",        re.compile(r"\bthrow\b")),
    ("catch",        re.compile(r"\bcatch\s*\(")),
    ("4xx/5xx",      re.compile(r"StatusCode::\w+_[45]\d\d")),
    ("Error::",      re.compile(r"\bError::(?!Success)\w+")),
    ("return false", re.compile(r"\breturn\s+false\s*;")),
]


# --------------------------------------------------------------------------
# Tool discovery and subprocess helpers
# --------------------------------------------------------------------------
def find_tool(name: str, version: str) -> str:
    for cand in (f"{name}-{version}", name):
        if shutil.which(cand):
            return cand
    sys.exit(f"error: {name} not found (tried {name}-{version} and {name})")


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, **kw)


def read_versions() -> dict[str, str]:
    env = {}
    for line in (ROOT / "scripts/versions.env").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


# --------------------------------------------------------------------------
# Step 1: optional short AFL++ sessions
# --------------------------------------------------------------------------
def seeds_for(target: str, default: Path) -> Path:
    """Custom harnesses (websocket, chunked) parse other formats than HTTP and
    must use their own seeds in corpora/<target>/baseline/."""
    d = ROOT / "corpora" / target / "baseline"
    if d.is_dir() and any(d.iterdir()):
        return d
    return default


def dict_for(target: str, upstream_dict: Path) -> Path | None:
    """Upstream's HTTP dictionary only fits the HTTP-level targets."""
    return upstream_dict if target in ("server_fuzzer", "client_fuzzer") else None


def fuzz_one(target: str, seconds: int, seeds: Path, dict_path: Path | None,
             work: Path) -> Path:
    out = work / "fuzz" / target
    if out.exists():
        shutil.rmtree(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, AFL_NO_UI="1", AFL_SKIP_CPUFREQ="1",
               AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1", AFL_QUIET="1")
    cmd = ["afl-fuzz", "-V", str(seconds), "-i", str(seeds), "-o", str(out)]
    if dict_path:
        cmd += ["-x", str(dict_path)]
    cmd += ["--", str(ROOT / "out/afl" / target)]
    with open(work / f"fuzz_{target}.log", "w") as log:
        subprocess.run(cmd, env=env, stdout=log, stderr=subprocess.STDOUT,
                       timeout=seconds + 120)
    q = out / "default" / "queue"
    print(f"[fuzz] {target}: {sum(1 for _ in q.glob('id:*'))} queue entries")
    return q


# --------------------------------------------------------------------------
# Step 2-3: replay and export per target
# --------------------------------------------------------------------------
def collect(target: str, inputs: list[Path], work: Path, profdata: str,
            llvmcov: str, header: Path) -> tuple[dict, dict]:
    tdir = work / "profiles" / target
    if tdir.exists():
        shutil.rmtree(tdir)
    tdir.mkdir(parents=True)
    binary = ROOT / "out/cov" / target
    env = dict(os.environ, LLVM_PROFILE_FILE=str(tdir / "%p.profraw"))
    # Replay each input directory in its own process: a crashing input then
    # only loses that directory's profile, and we log it instead of aborting.
    for d in inputs:
        r = subprocess.run([str(binary), str(d)], env=env,
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(f"[warn] {target}: replay of {d} exited {r.returncode}")
    raws = sorted(map(str, tdir.glob("*.profraw")))
    pd = tdir / "merged.profdata"
    run([profdata, "merge", "-sparse", *raws, "-o", str(pd)])
    base = [llvmcov, "export", str(binary), f"-instr-profile={pd}", str(header)]
    js = json.loads(run(base + ["-format=text"], capture_output=True,
                        text=True).stdout)
    lcov = run(base + ["-format=lcov"], capture_output=True, text=True).stdout
    lines: dict[int, int] = {}
    for ln in lcov.splitlines():
        if ln.startswith("DA:"):
            no, cnt = ln[3:].split(",")[:2]
            lines[int(no)] = max(lines.get(int(no), 0), int(cnt))
    return js, lines


# --------------------------------------------------------------------------
# Step 4: combine and analyze
# --------------------------------------------------------------------------
@dataclass
class Func:
    key: tuple[int, int]
    name: str
    start: int
    end: int
    count: int = 0
    hit_by: set = field(default_factory=set)
    branches: dict = field(default_factory=dict)  # (line,col) -> [t, f]
    module: str = OTHER
    lines: set = field(default_factory=set)       # instrumented lines owned

    @property
    def branch_total(self) -> int:
        return 2 * len(self.branches)

    @property
    def branch_cov(self) -> int:
        return sum((t > 0) + (f > 0) for t, f in self.branches.values())


def simplify(demangled: str) -> str:
    """'bool detail::foo<T>(int, ...)::'lambda'(...)' -> 'detail::foo::<lambda>'."""
    depth, out = 0, []
    for ch in demangled:          # drop template arguments
        if ch == "<":
            depth += 1
        elif ch == ">" and depth:
            depth -= 1
        elif depth == 0:
            out.append(ch)
    s = re.sub(r"\[abi:\w+\]", "", "".join(out))
    is_lambda = "'lambda" in s
    if "(" in s:
        s = s[: s.index("(")]     # drop parameter list (and anything after)
    s = s.split()[-1] if s.split() else s   # drop return type
    s = s.replace("httplib::detail::", "detail::").replace("httplib::", "")
    return s + ("::<lambda>" if is_lambda else "")


def classify(name: str) -> str:
    for mod, pat in MODULES:
        if re.search(pat, name):
            return mod
    return OTHER


def combine(per_target: dict[str, tuple[dict, dict]], header: Path,
            cxxfilt: str) -> tuple[dict, dict[int, int]]:
    hdr = str(header.resolve())
    funcs: dict[tuple[int, int], Func] = {}
    raw = []
    for target, (js, _) in per_target.items():
        for f in js["data"][0]["functions"]:
            if not f["filenames"] or Path(f["filenames"][0]).resolve() != Path(hdr):
                continue
            regs = [r for r in f["regions"] if r[5] == 0]  # fileId 0 = httplib.h
            if not regs:
                continue
            raw.append((target, f, regs))

    names = run([cxxfilt], input="\n".join(f["name"] for _, f, _ in raw),
                capture_output=True, text=True).stdout.splitlines()

    for (target, f, regs), dem in zip(raw, names):
        start = (regs[0][0], regs[0][1])
        end = max(r[2] for r in regs)
        fn = funcs.get(start)
        if fn is None:
            fn = funcs[start] = Func(start, simplify(dem), start[0], end)
        fn.end = max(fn.end, end)
        fn.count += f["count"]
        if f["count"] > 0:
            fn.hit_by.add(target)
        for b in f.get("branches", []):
            if b[6] != 0:  # branch must be in httplib.h itself
                continue
            k = (b[0], b[1])
            cur = fn.branches.setdefault(k, [0, 0])
            cur[0] += b[4]
            cur[1] += b[5]

    # Union of line counts across targets.
    lines: dict[int, int] = collections.defaultdict(int)
    for _, (_, lc) in per_target.items():
        for no, c in lc.items():
            lines[no] += c

    # Assign each instrumented line to its innermost function (lambdas are
    # nested inside their enclosing function, so paint large spans first).
    owner: dict[int, Func] = {}
    for fn in sorted(funcs.values(), key=lambda x: -(x.end - x.start)):
        for no in range(fn.start, fn.end + 1):
            if no in lines:
                owner[no] = fn
    for no, fn in owner.items():
        fn.lines.add(no)
    for fn in funcs.values():
        fn.module = classify(fn.name)
        # A lambda belongs to the module of the function that encloses it.
        if fn.name.endswith("<lambda>") or fn.module == OTHER:
            encl = [g for g in funcs.values() if g is not fn
                    and g.start <= fn.start and g.end >= fn.end
                    and not g.name.endswith("<lambda>")]
            if encl:
                inner = min(encl, key=lambda g: g.end - g.start)
                m = classify(inner.name)
                if m != OTHER:
                    fn.module = m
    return funcs, dict(lines)


def per_target_summary(js: dict, header: Path) -> dict:
    for f in js["data"][0]["files"]:
        if Path(f["filename"]).resolve() == header.resolve():
            s = f["summary"]
            return {k: (s[k]["covered"], s[k]["count"])
                    for k in ("lines", "functions", "branches", "regions")}
    return {}


def find_error_paths(header: Path, lines: dict[int, int],
                     owner_of: dict[int, Func]) -> list[dict]:
    src = header.read_text(errors="replace").splitlines()
    hits = []
    for no, text in enumerate(src, start=1):
        if no not in lines or lines[no] > 0:
            continue
        for kind, pat in ERROR_PATTERNS:
            if pat.search(text):
                fn = owner_of.get(no)
                hits.append({"line": no, "kind": kind, "code": text.strip(),
                             "func": fn.name if fn else "?",
                             "module": fn.module if fn else OTHER})
                break
    return hits


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
def pct(a: int, b: int) -> str:
    return f"{100.0 * a / b:5.1f}%" if b else "  n/a"


def write_report(path: Path, args, versions, inputs_desc, target_sums,
                 funcs, lines, errors, notes: str | None) -> None:
    fl = list(funcs.values())
    mods = [m for m, _ in MODULES] + [OTHER]
    by_mod: dict[str, list[Func]] = collections.defaultdict(list)
    for fn in fl:
        by_mod[fn.module].append(fn)

    L = []
    w = L.append
    w("# Coverage-Gap Report: cpp-httplib upstream fuzzers\n")
    w(f"_Generated by `scripts/analyze_coverage_gaps.py` on "
      f"{dt.datetime.now().strftime('%Y-%m-%d %H:%M')}._\n")
    w("## 1. Setup\n")
    w(f"- cpp-httplib commit: `{versions.get('HTTPLIB_COMMIT', '?')[:12]}`; "
      f"AFL++ {versions.get('AFLPP_TAG', '?')}; LLVM {versions.get('LLVM_VERSION', '?')}")
    w(f"- Inputs replayed: {inputs_desc}")
    w("- Coverage builds: `out/cov/<target>` (clang source-based coverage, "
      "`harness/cov_runner.cc`, no sanitizers)")
    w("- Each target is exported separately and combined by source location, "
      "because merging profiles from different binaries drops functions with "
      "mismatched hashes.")
    w("- Scope: only code inside `httplib.h`. Functions that are never "
      "emitted in any binary (uninstantiated templates, code under disabled "
      "`#ifdef`s such as OpenSSL) are invisible to this report.\n")

    w("## 2. Coverage per fuzz target (httplib.h only)\n")
    w("| Target | Lines | Functions | Branches |")
    w("|---|---|---|---|")
    for t, s in target_sums.items():
        w(f"| `{t}` | {s['lines'][0]}/{s['lines'][1]} ({pct(*s['lines']).strip()}) "
          f"| {s['functions'][0]}/{s['functions'][1]} ({pct(*s['functions']).strip()}) "
          f"| {s['branches'][0]}/{s['branches'][1]} ({pct(*s['branches']).strip()}) |")
    tl = sum(1 for c in lines.values() if c > 0)
    tf = sum(1 for f in fl if f.count > 0)
    tb = sum(f.branch_cov for f in fl)
    tbt = sum(f.branch_total for f in fl)
    w(f"| **Union of all {len(target_sums)}** | **{tl}/{len(lines)} ({pct(tl, len(lines)).strip()})** "
      f"| **{tf}/{len(fl)} ({pct(tf, len(fl)).strip()})** "
      f"| **{tb}/{tbt} ({pct(tb, tbt).strip()})** |\n")
    w("Lines are distinct source lines of httplib.h (lcov `DA` records), so "
      "template instantiations are counted once. Functions and branches per "
      "target come from `llvm-cov export` summaries, which count each "
      "instantiation separately; the union row merges them by source "
      "location. Denominators differ per target because each binary only "
      "contains the code its harness pulls in.\n")

    w("## 3. Coverage per module (union of all targets)\n")
    w("| Module | Functions reached | Lines | Branches | Uncovered lines | Reached by |")
    w("|---|---|---|---|---|---|")
    mod_rows = []
    for m in mods:
        fs = by_mod.get(m, [])
        if not fs:
            continue
        ln = set().union(*(f.lines for f in fs))
        lh = sum(1 for n in ln if lines.get(n, 0) > 0)
        fr = sum(1 for f in fs if f.count > 0)
        bc = sum(f.branch_cov for f in fs)
        bt = sum(f.branch_total for f in fs)
        who = collections.Counter(t for f in fs for t in f.hit_by)
        who_s = ", ".join(t.replace("_fuzzer", "") for t, _ in who.most_common(3)) or "none"
        tag = " *(out of scope)*" if m in OUT_OF_SCOPE else ""
        w(f"| {m}{tag} | {fr}/{len(fs)} | {lh}/{len(ln)} ({pct(lh, len(ln)).strip()}) "
          f"| {bc}/{bt} ({pct(bc, bt).strip()}) | {len(ln) - lh} | {who_s} |")
        mod_rows.append((m, len(ln) - lh, lh, len(ln)))
    w("\nRows marked *out of scope* need real sockets, files or threads, so "
      "in-memory harnesses are not expected to reach them.\n")

    w("## 4. Unreached functions (0 executions in every target)\n")
    w("Sorted by instrumented lines, largest first. Accessors under 3 lines "
      "are omitted.\n")
    for m in mods:
        if m in OUT_OF_SCOPE:
            continue
        zs = sorted((f for f in by_mod.get(m, []) if f.count == 0
                     and len(f.lines) >= 3), key=lambda f: -len(f.lines))
        if not zs:
            continue
        w(f"### {m} ({len(zs)} functions)\n")
        w("| Function | Lines in httplib.h | Instrumented lines |")
        w("|---|---|---|")
        for f in zs[: args.max_rows]:
            w(f"| `{f.name}` | {f.start}-{f.end} | {len(f.lines)} |")
        if len(zs) > args.max_rows:
            w(f"| ... {len(zs) - args.max_rows} more | | |")
        w("")

    w("## 5. Reached but weakly tested functions (branch coverage < 50%)\n")
    w("Executed at least once, with 4 or more branch outcomes, sorted by "
      "uncovered branch outcomes.\n")
    w("| Module | Function | Lines | Branches covered | Hit by |")
    w("|---|---|---|---|---|")
    weak = [f for f in fl if f.count > 0 and f.branch_total >= 4
            and f.branch_cov / f.branch_total < 0.5 and f.module not in OUT_OF_SCOPE]
    weak.sort(key=lambda f: -(f.branch_total - f.branch_cov))
    for f in weak[: args.max_rows * 2]:
        w(f"| {f.module} | `{f.name}` | {f.start}-{f.end} | "
          f"{f.branch_cov}/{f.branch_total} ({pct(f.branch_cov, f.branch_total).strip()}) "
          f"| {', '.join(sorted(t.replace('_fuzzer', '') for t in f.hit_by))} |")
    w("")

    w("## 6. Unexecuted error-handling paths\n")
    w("Instrumented lines with 0 executions that contain `throw`, `catch (`, "
      "a 4xx/5xx status, an `Error::` value, or `return false;`. Out-of-scope "
      "modules are excluded.\n")
    errs = [e for e in errors if e["module"] not in OUT_OF_SCOPE]
    cnt = collections.Counter((e["module"], e["kind"]) for e in errs)
    w("| Module | throw | catch | 4xx/5xx | Error:: | return false | Total |")
    w("|---|---|---|---|---|---|---|")
    for m in mods:
        if m in OUT_OF_SCOPE:
            continue
        row = [cnt.get((m, k), 0) for k, _ in ERROR_PATTERNS]
        if sum(row):
            w(f"| {m} | " + " | ".join(map(str, row)) + f" | {sum(row)} |")
    w("\n<details><summary>Full list of unexecuted error lines</summary>\n")
    w("| Line | Kind | Module | Function | Code |")
    w("|---|---|---|---|---|")
    for e in errs:
        code = e["code"].replace("|", "\\|")[:90]
        w(f"| {e['line']} | {e['kind']} | {e['module']} | `{e['func']}` | `{code}` |")
    w("\n</details>\n")

    w("## 7. Candidate targets (auto-ranked)\n")
    w("In-scope modules ranked by uncovered instrumented lines. This is the raw "
      "signal; the recommendations below interpret it.\n")
    w("| Rank | Module | Uncovered lines | Current line coverage |")
    w("|---|---|---|---|")
    ranked = sorted((r for r in mod_rows if r[0] not in OUT_OF_SCOPE and r[0] != OTHER),
                    key=lambda r: -r[1])
    for i, (m, unc, lh, lt) in enumerate(ranked, 1):
        w(f"| {i} | {m} | {unc} | {pct(lh, lt).strip()} |")
    w("")

    if notes:
        w("## 8. Recommendations\n")
        w(notes.strip() + "\n")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(L))


# --------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--targets", nargs="+", default=TARGETS)
    ap.add_argument("--corpus", type=Path,
                    default=ROOT / "third_party/cpp-httplib/test/fuzzing/corpus")
    ap.add_argument("--extra-input", type=Path, action="append", default=[],
                    help="additional input dir replayed through every target")
    ap.add_argument("--fuzz-seconds", type=int, default=0,
                    help="run AFL++ this long per target first (0 = seeds only)")
    ap.add_argument("--reuse-fuzz", action="store_true",
                    help="reuse AFL++ queues from a previous --fuzz-seconds run "
                         "in --work instead of fuzzing again")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1,
                    help="parallel AFL++ sessions (default: nproc)")
    ap.add_argument("--work", type=Path, default=ROOT / "results/coverage-gap")
    ap.add_argument("--report", type=Path, default=ROOT / "docs/COVERAGE_GAP_REPORT.md")
    ap.add_argument("--notes", type=Path, default=ROOT / "docs/coverage_gap_notes.md",
                    help="hand-written recommendations appended as section 8")
    ap.add_argument("--max-rows", type=int, default=15)
    args = ap.parse_args()

    versions = read_versions()
    llvm = versions.get("LLVM_VERSION", "18")
    profdata = find_tool("llvm-profdata", llvm)
    llvmcov = find_tool("llvm-cov", llvm)
    cxxfilt = find_tool("llvm-cxxfilt", llvm)
    header = ROOT / "third_party/cpp-httplib/httplib.h"
    dict_path = ROOT / "third_party/cpp-httplib/test/fuzzing/server_fuzzer.dict"
    for t in args.targets:
        if not (ROOT / "out/cov" / t).exists():
            sys.exit(f"error: out/cov/{t} missing; run scripts/build.sh first")
    args.work.mkdir(parents=True, exist_ok=True)

    queues: dict[str, Path] = {}
    if args.reuse_fuzz:
        for t in args.targets:
            q = args.work / "fuzz" / t / "default" / "queue"
            if q.exists():
                queues[t] = q
                stats = q.parent / "fuzzer_stats"
                if stats.exists() and not args.fuzz_seconds:
                    for ln in stats.read_text().splitlines():
                        if ln.startswith("run_time"):
                            args.fuzz_seconds = int(ln.split(":")[1])
        print(f"[fuzz] reusing queues for {sorted(queues)}")
    elif args.fuzz_seconds > 0:
        if not shutil.which("afl-fuzz"):
            sys.exit("error: afl-fuzz not on PATH")
        print(f"[fuzz] {len(args.targets)} targets x {args.fuzz_seconds}s, "
              f"{args.jobs} in parallel")
        with cf.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            futs = {ex.submit(fuzz_one, t, args.fuzz_seconds,
                              seeds_for(t, args.corpus), dict_for(t, dict_path),
                              args.work): t for t in args.targets}
            for fu in cf.as_completed(futs):
                queues[futs[fu]] = fu.result()

    per_target = {}
    sums = {}
    for t in args.targets:
        inputs = [seeds_for(t, args.corpus), *args.extra_input]
        if t in queues and queues[t].exists():
            inputs.append(queues[t])
        js, lc = collect(t, inputs, args.work, profdata, llvmcov, header)
        per_target[t] = (js, lc)
        sums[t] = per_target_summary(js, header)
        # Lines: distinct source lines (lcov DA), same basis as the union row.
        sums[t]["lines"] = (sum(1 for c in lc.values() if c > 0), len(lc))
        s = sums[t]
        print(f"[cov] {t:26s} lines {pct(*s['lines'])}  "
              f"funcs {pct(*s['functions'])}  branches {pct(*s['branches'])}")

    funcs, lines = combine(per_target, header, cxxfilt)
    owner_of = {n: f for f in funcs.values() for n in f.lines}
    errors = find_error_paths(header, lines, owner_of)

    desc = f"upstream seed corpus (`{args.corpus.relative_to(ROOT)}`)"
    if args.extra_input:
        desc += " + " + ", ".join(f"`{p}`" for p in args.extra_input)
    if queues:
        desc += (f" + each target's own AFL++ queue after ~{args.fuzz_seconds}s "
                 f"of fuzzing (ASan+UBSan build, upstream seeds and dictionary)")
    notes = args.notes.read_text() if args.notes.exists() else None
    write_report(args.report, args, versions, desc, sums, funcs, lines, errors, notes)

    # Machine-readable dump for plots and later comparisons.
    dump = {"targets": sums,
            "functions": [{"name": f.name, "module": f.module, "start": f.start,
                           "end": f.end, "count": f.count,
                           "hit_by": sorted(f.hit_by),
                           "lines": len(f.lines),
                           "lines_hit": sum(1 for n in f.lines if lines.get(n, 0) > 0),
                           "branches": [f.branch_cov, f.branch_total]}
                          for f in sorted(funcs.values(), key=lambda f: f.start)],
                  "error_paths": errors}
    jpath = args.work / f"{args.report.stem}.json"
    jpath.write_text(json.dumps(dump, indent=1))
    print(f"[done] report -> {args.report}; data -> {jpath}")


if __name__ == "__main__":
    main()
