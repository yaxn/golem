"""
 * Licensed under the Apache License, Version 2.0 (the “License”);
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an “AS IS” BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
"""
    
#!/usr/bin/env python3
import os
import io
import json
import subprocess
import argparse
import re
import shutil
import requests
import openai
import chromadb
import ollama
from chromadb import PersistentClient, HttpClient
from chromadb.config import Settings, DEFAULT_TENANT, DEFAULT_DATABASE
import sys
from pathlib import Path
from typing import Set, List, Dict, Optional, Tuple
import pydot
import time
import signal
import psutil
import concurrent.futures
import threading

# Default arguments (if not present command line)
DEFAULT_SEMGREP_RULES_DIR = Path(os.getcwd()) / 'semgrep-rules'
DEFAULT_SEMGREP_OUTPUT    = 'result_scan.json'
DEFAULT_SLICE_DEPTH       = 3
DEFAULT_LLM_TIMEOUT = 600  # seconds
MAX_DOT_NODES = 50  # for LLM
MAX_DOT_EDGES = 100  # for LLM
ALLOWED_EXTENSIONS = {'.c', '.cpp', '.h', '.hpp', '.cxx', '.cc'}
FUNC_DEF_REGEX = re.compile(
    r'^\s*[\w\*\s]+\s+(?P<name>\w+)\s*\([^)]*\)\s*\{'
)

# ---------------------------------------------------------------------------
# LLM language prompts
# ---------------------------------------------------------------------------
LANG_PROMPTS = {
    'en': (
        "You are a security auditor assistant. Analyze the provided Semgrep findings "
        "and graph artifacts to determine if they are true positives, false positives, "
        "or require manual review. Respond in English."
    ),
    'ru': (
        "You are a security auditor assistant. Analyze the provided Semgrep findings "
        "and graph artifacts to determine if they are true positives, false positives, "
        "or require manual review. Respond in Russian."
    ),
    'de': (
        "You are a security auditor assistant. Analyze the provided Semgrep findings "
        "and graph artifacts to determine if they are true positives, false positives, "
        "or require manual review. Respond in German."
    ),
    'fr': (
        "You are a security auditor assistant. Analyze the provided Semgrep findings "
        "and graph artifacts to determine if they are true positives, false positives, "
        "or require manual review. Respond in French."
    ),
}

def get_system_prompt(lang: str) -> str:
    return LANG_PROMPTS.get(lang, LANG_PROMPTS['en'])


# ---------------------------------------------------------------------------
# Semgrep
# CHANGED: run_semgrep now accepts --semgrep-exclude as raw rule IDs passed
# directly to --exclude-rule. The previous logic tried to auto-detect yaml
# globs vs rule IDs which caused confusion.  The simplest and most reliable
# approach: pass every pattern straight to --exclude-rule (semgrep flag that
# accepts full dotted rule IDs like
# "opt.golem2.semgrep-rules.rules.generic.raptor-bad-words").
# If you want to exclude a whole yaml file, pass its rule-id prefix instead.
# ---------------------------------------------------------------------------

def run_semgrep(
    project_dir: Path,
    report_dir: Path,
    rules_dir: Path,
    output_filename: str,
    exclude_rule_ids: List[str] = None,
) -> bool:
    """
    Run Semgrep scan on project_dir.

    exclude_rule_ids: list of full Semgrep rule IDs passed via --exclude-rule.
    Semgrep rule ID is the dotted string shown in JSON output as 'check_id',
    e.g. "opt.golem2.semgrep-rules.rules.generic.raptor-bad-words".
    Pass the full ID or a prefix — semgrep supports prefix matching.

    Example CLI usage:
        --semgrep-exclude opt.golem2.semgrep-rules.rules.generic.raptor-bad-words
        --semgrep-exclude opt.golem2.semgrep-rules.rules.generic
    """
    print(f"[+] Scanning '{project_dir}' with rules '{rules_dir}'...")
    output_path = report_dir / output_filename

    cmd = [
        'semgrep',
        '--timeout', '300',
        '--timeout-threshold', '0',
        '--max-target-bytes', '0',
        '--config', str(rules_dir),
        '--json',
        '-o', str(output_path),
    ]

    # Each pattern is passed directly as a rule ID to --exclude-rule.
    # Semgrep matches by prefix, so passing the full dotted path works.
    if exclude_rule_ids:
        for rule_id in exclude_rule_ids:
            cmd += ['--exclude-rule', rule_id]
        print(f"  [i] Excluding rule IDs: {exclude_rule_ids}")

    cmd.append(str(project_dir))
    print(f"  [i] semgrep --config {rules_dir} [+{len(exclude_rule_ids or [])} excludes] ...")

    proc = subprocess.run(cmd, cwd=project_dir, capture_output=True, text=True)

    if proc.returncode != 0:
        print(f"  [!] Semgrep stderr: {proc.stderr[:300]}")
        if not output_path.exists():
            print("  [ERROR] No output file generated")
            return False

    print("[+] Semgrep done!")
    return True


def load_semgrep_results(path: Path) -> list:
    data = json.loads(path.read_text())
    findings = []
    for res in data.get('results', []):
        p = res.get('path')
        src = p.get('repr') if isinstance(p, dict) else p
        if not src or Path(src).suffix.lower() not in ALLOWED_EXTENSIONS:
            continue
        findings.append({
            'finding': {
                'file': src,
                'line': res['start']['line'],
                'rule_id': res.get('check_id')
            },
            'function': res.get('extra', {}).get('metadata', {}).get('function')
        })
    return findings


# ---------------------------------------------------------------------------
# LLVM .ll compilation
# ---------------------------------------------------------------------------

def _clang_compile_single(src: Path, out_ll: Path,
                           extra_flags: List[str] = None) -> bool:
    """Compile a single C/C++ file to LLVM IR without linking."""
    suffix = src.suffix.lower()
    compiler = 'clang++' if suffix in {'.cpp', '.cxx', '.cc', '.hpp'} else 'clang'
    flags = [
        '-S', '-emit-llvm',
        '-g0',            # without debug info
        '-O0',            # without optimization
        '-w',             # disable warnings
        '-I', str(src.parent),
    ]
    if extra_flags:
        flags.extend(extra_flags)

    cmd = [compiler] + flags + [str(src), '-o', str(out_ll)]
    result = subprocess.run(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=120
    )
    if result.returncode != 0:
        # print only first error line
        first_err = result.stderr.decode(errors='replace').splitlines()
        print(f"  [!] {src.name}: {first_err[0] if first_err else '(no output)'}")
        return False
    return True


# Recursively find all .c .cpp files in project dit and compile to .ll
def generate_ll_for_project(
        project_dir: Path,
        ll_output_dir: Path,
        extra_include_dirs: List[str] = None,
        jobs: int = 4
) -> List[Path]:
    """
    Recursively find all .c/.cpp files and compile them to .ll in parallel.

    Output naming: flatten relative path, e.g.
        src/net/tcp.cpp  ->  src_net_tcp.cpp.ll
    This avoids name collisions and is matched in find_ll_file().
    """
    ll_output_dir.mkdir(parents=True, exist_ok=True)

    # get all include flags
    extra_flags: List[str] = []
    if extra_include_dirs:
        for inc in extra_include_dirs:
            extra_flags += ['-I', inc]

    # find include folders
    for candidate in ['include', 'inc', 'src', 'lib', 'common', 'headers']:
        inc_path = project_dir / candidate
        if inc_path.is_dir():
            extra_flags += ['-I', str(inc_path)]

    sources: List[Path] = []
    for ext in ['*.c', '*.cpp', '*.cxx', '*.cc']:
        sources.extend(project_dir.rglob(ext))
    print(f"[+] Found {len(sources)} source files. Compiling to LLVM IR "
          f"(jobs={jobs})...")

    generated: List[Path] = []
    lock = threading.Lock()

    def _compile(src: Path):
        # make unique name
        rel = src.relative_to(project_dir)
        stem = str(rel).replace('/', '_').replace('\\', '_').replace(' ', '_')
        out_ll = ll_output_dir / (stem + '.ll')
        if out_ll.exists():
            with lock:
                generated.append(out_ll)
            return
        ok = _clang_compile_single(src, out_ll, extra_flags)
        if ok:
            with lock:
                generated.append(out_ll)

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        list(ex.map(_compile, sources))

    print(f"[+] Successfully compiled {len(generated)}/{len(sources)} files to .ll")
    return generated


def infer_function_name(source_file: Path, line_no: int) -> Optional[str]:
    name = None
    try:
        for idx, line in enumerate(source_file.read_text().splitlines(), start=1):
            if idx > line_no: break
            m = FUNC_DEF_REGEX.match(line)
            if m: name = m.group('name')
    except Exception:
        pass
    return name


def find_ll_file(source_path: str, root: Path,
                project_dir: Optional[Path] = None) -> Optional[Path]:
    """
    Search for a .ll file that corresponds to source_path.

    Priority:
      1. Flatten name (generated by generate_ll_for_project):
         "src/foo/bar.c" -> stem "src_foo_bar.c"
      2. Exact stem match: "bar"
      3. Suffix match: "*_bar"
    """
    src = Path(source_path)
    base_stem = src.stem
    all_ll = list(root.rglob('*.ll'))

    # 1. Flatten
    if project_dir:
        try:
            rel = src.relative_to(project_dir)
        except ValueError:
            rel = src
        flat_stem = str(rel).replace('/', '_').replace('\\', '_').replace(' ', '_')
        for ll in all_ll:
            if ll.stem == flat_stem:
                return ll

    # 2. Stem
    for ll in all_ll:
        if ll.stem == base_stem:
            return ll

    # 3. Suffix
    for ll in all_ll:
        if ll.stem.endswith('_' + base_stem):
            return ll

    return None

# ---------------------------------------------------------------------------
# LLVM graph generation
# ---------------------------------------------------------------------------

def generate_graphs(ll_file: Path, callgraph_dir: Path, cfg_dir: Path) -> Path:
    """
    Generate callgraph and CFG dot files from a .ll file.

    Important: opt -passes="dot-cfg" writes .dot files to cwd, not to -o.
    So we set cwd=cfg_dir to make them land in the right place.
    opt -passes="dot-callgraph" supports -o, so we pass the target path.
    """
    print(f"  [+] Generating LLVM callgraph and CFG for {ll_file.name}...")
    stem = ll_file.stem
    cg_dot = callgraph_dir / f"{stem}.ll.callgraph.dot"
    r1 = subprocess.run(
        f'opt -passes="dot-callgraph" "{ll_file}" -o "{cg_dot}"',
        cwd=str(callgraph_dir), shell=True,
        capture_output=True, text=True
    )
    if not cg_dot.exists():
        raise subprocess.CalledProcessError(
            r1.returncode, 'opt dot-callgraph', r1.stderr
        )

    # CFG — cwd=cfg_dir
    r2 = subprocess.run(
        f'opt -passes="dot-cfg" "{ll_file}" -o /dev/null',
        cwd=str(cfg_dir), shell=True,
        capture_output=True, text=True,
    )
    # opt : ".foo.dot" to "foo.dot"
    for hidden in list(cfg_dir.glob(".*.dot")):
        visible = hidden.parent / hidden.name.lstrip('.')
        hidden.rename(visible)

    cfg_count = len(list(cfg_dir.glob("*.dot")))
    if cfg_count == 0:
        print(f"  [!] dot-cfg: no .dot for {ll_file.name}")
        if r2.stderr:
            print(f"      {r2.stderr[:200]}")    

    print(f"[+] CFG ({cfg_count}) and callgraph generation done!")
    return cg_dot


def slice_cfg(cfg_path: Path, target_line: int, 
              depth: int = DEFAULT_SLICE_DEPTH) -> Optional[str]:
    """Extract a backward+forward slice of the CFG around target_line."""
    graphs = pydot.graph_from_dot_file(str(cfg_path)) or []
    if not graphs:
        return None
    graph = graphs[0]
    nodes = [n for n in graph.get_nodes()
             if f":{target_line}" in n.get_attributes().get('label', '')]
    if not nodes:
        return None
    slice_nodes: Set = set(nodes)
    frontier: Set = set(nodes)
    for _ in range(depth):
        next_front: Set = set()
        for e in graph.get_edges():
            src, dst = e.get_source(), e.get_destination()
            if any(n.get_name() == dst for n in frontier):
                next_front.update(n for n in graph.get_nodes() if n.get_name()==src)
            if any(n.get_name() == src for n in frontier):
                next_front.update(n for n in graph.get_nodes() if n.get_name()==dst)
        slice_nodes |= next_front
        frontier = next_front
    sub = pydot.Dot(graph_type='digraph') 
    names = {n.get_name() for n in slice_nodes}
    for n in slice_nodes: 
        sub.add_node(n)
    for e in graph.get_edges():
        if e.get_source() in names and e.get_destination() in names: 
            sub.add_edge(e)
    return sub.to_string()


def copy_source_files(findings: list, project_dir: Path, report_dir: Path) -> None:
    print("[+] Copying source files to report...")
    src_dir = report_dir / 'src'
    src_dir.mkdir(exist_ok=True)
    copied: Set[str] = set()
    count = 0
    for entry in findings:
        sf = entry['finding']['file']
        if sf in copied:
            continue
        copied.add(sf)
        sp = project_dir / sf
        if sp.exists():
            try:
                shutil.copy2(sp, src_dir / sp.name)
                count += 1
            except Exception as e:
                print(f"  [!] Error copying {sf}: {e}")
        else:
            print(f"  [!] Source file not found: {sf}")
    print(f"[+] Copied {count} source files")


# ---------------------------------------------------------------------------
# ChromaDB helpers — CHANGED: support both local (PersistentClient) and
# remote (HttpClient) ChromaDB.  Used by Ollama RAG mode.
# ---------------------------------------------------------------------------

def _get_chroma_collection(
    report_dir: Path,
    chroma_host: Optional[str] = None,
    chroma_port: int = 8000,
    collection_name: str = "security_analysis",
) -> chromadb.Collection:
    """
    Return a ChromaDB collection.

    If chroma_host is provided, connect to a remote ChromaDB server via HTTP.
    Otherwise use a local PersistentClient stored inside report_dir.

    Remote mode is intended for Docker deployments where ChromaDB runs as a
    separate container:
        docker run -p 8000:8000 chromadb/chroma
    Then pass:  --chroma-host chromadb-container  --chroma-port 8000
    """
    if chroma_host:
        print(f"[+] Connecting to remote ChromaDB at {chroma_host}:{chroma_port}")
        client = HttpClient(host=chroma_host, port=chroma_port)
    else:
        db_dir = report_dir / "chroma_db"
        if db_dir.exists():
            shutil.rmtree(db_dir)
        print(f"[+] Using local ChromaDB at {db_dir}")
        client = PersistentClient(
            path=str(db_dir),
            settings=Settings(),
            tenant=DEFAULT_TENANT,
            database=DEFAULT_DATABASE,
        )

    try:
        client.delete_collection(collection_name)
    except Exception:
        pass
    return client.create_collection(name=collection_name)


def _add_to_chroma(
    collection: chromadb.Collection,
    findings: List[Dict],
    report_dir: Path,
    embed_fn,          # callable(text: str) -> List[float]
) -> int:
    """
    Index source files into ChromaDB using the provided embedding function.
    Returns the number of indexed documents.
    """
    src_dir = report_dir / 'src'
    indexed = 0
    for idx, entry in enumerate(findings):
        src_file = src_dir / Path(entry['finding']['file']).name
        if not src_file.exists():
            continue
        content = src_file.read_text(errors='replace')
        try:
            emb = embed_fn(content)
        except Exception as e:
            print(f"  [!] Embedding failed for {src_file.name}: {e}")
            continue
        collection.add(
            ids=[f"finding_{idx}"],
            embeddings=[emb],
            documents=[content],
            metadatas=[{
                "file":     entry['finding']['file'],
                "line":     str(entry['finding']['line']),
                "function": entry.get('function') or '',
                "rule_id":  entry['finding'].get('rule_id', 'N/A'),
            }]
        )
        indexed += 1
    print(f"[+] ChromaDB: indexed {indexed} documents")
    return indexed


def retrieve_context(collection: chromadb.Collection,
                     query: str,
                     n_results: int = 3,
                     embed_model: str = "mxbai-embed-large") -> List[str]:
    """
    Find in ChromaDB most relevant code fragment for current findings.
    Return list of line-document (source code).
    Usage in rag-mode for reach prompt.
    """
    try:
        resp = ollama.embed(model=embed_model, input=query)
        q_emb = resp.get('embeddings') or resp.get('data', [])[0]['embeddings']
        results = collection.query(query_embeddings=[q_emb], n_results=n_results)
        return results['documents'][0]
    except Exception as e:
        print(f"  [!] RAG retrieval failed: {e}")
        return []


def build_rag_enriched_content(
    report_dir: Path,
    findings: List[Dict],
    collection: chromadb.Collection,
    lang: str = "en",
    embed_model: str = "mxbai-embed-large",
    n_results: int = 2,
) -> str:
    """
    Build prompt with RAG-enchantment:
    for each findings took from ChromaDB most relevant
    fragment code and include these into prompt instead of fully source.

    This mostly smarted that --include-sources:
    RAG uses only code in security warnings.
    This feature decrease token count with high relevant.
    """
    content = "# RAG-Enriched Security Analysis\n\n"
    content += f"## Semgrep Findings ({len(findings)} total)\n\n"

    if findings:
        content += "| # | File | Line | Function | Rule |\n"
        content += "|---|------|------|----------|------|\n"
        for i, e in enumerate(findings, 1):
            fn = e.get("function", "N/A")
            rule = e['finding'].get('rule_id', 'N/A')
            content += (
                f"| {i} | {Path(e['finding']['file']).name} | {e['finding']['line']} "
                f"| {fn} | {rule} |\n"
            )
        content += "\n"

    content += "## Relevant Code Context (RAG)\n\n"
    for i, entry in enumerate(findings, 1):
        query = (
            f"function {entry.get('function', '')} "
            f"line {entry['finding']['line']} "
            f"rule {entry['finding'].get('rule_id', '')}"
        )
        docs = retrieve_context(collection, query,
                                n_results=n_results,
                                embed_model=embed_model)
        if docs:
            content += f"### Finding #{i} — {entry.get('function', 'N/A')}\n"
            for j, doc in enumerate(docs, 1):
                # Берём только ±20 строк вокруг finding line из найденного документа
                lines = doc.splitlines()
                target = entry['finding']['line'] - 1
                start = max(0, target - 15)
                end   = min(len(lines), target + 15)
                snippet = "\n".join(
                    f"{k+1:4d} | {lines[k]}" for k in range(start, end)
                )
                content += f"```c\n{snippet}\n```\n\n"

    content += (
        "## Analysis Task\n"
        "For each finding, using the code context above:\n"
        "1. **Executive Summary** — vulnerability class, affected function\n"
        "2. **Decision Table** — reachable? sanitized? Verdict\n"
        "3. **Remediation** — concrete fix\n"
        "4. **Conclusion** — risk level\n"
    )
    return content


def _query_chroma(
    collection: chromadb.Collection,
    query: str,
    embed_fn,
    n_results: int = 2,
) -> List[str]:
    """Query ChromaDB and return the top-n matching document texts."""
    try:
        q_emb   = embed_fn(query)
        results = collection.query(query_embeddings=[q_emb], n_results=n_results)
        return results['documents'][0]
    except Exception as e:
        print(f"  [!] ChromaDB query failed: {e}")
        return []


def _build_rag_content(
    report_dir: Path,
    findings: List[Dict],
    collection: chromadb.Collection,
    embed_fn,
    n_results: int = 2,
) -> str:
    """
    Build a RAG-enriched prompt.
    For each finding, retrieve the most relevant code snippets from ChromaDB
    and include only ±15 lines around the vulnerable line — not the whole file.
    This keeps token usage low while maximising context relevance.
    """
    content  = "# RAG-Enriched Security Analysis\n\n"
    content += f"## Semgrep Findings ({len(findings)} total)\n\n"
    if findings:
        content += "| # | File | Line | Function | Rule |\n"
        content += "|---|------|------|----------|------|\n"
        for i, e in enumerate(findings, 1):
            fn   = e.get("function", "N/A")
            rule = e['finding'].get('rule_id', 'N/A')
            content += (
                f"| {i} | {Path(e['finding']['file']).name} | {e['finding']['line']} "
                f"| {fn} | {rule} |\n"
            )
        content += "\n"

    content += "## Relevant Code Context (RAG)\n\n"
    for i, entry in enumerate(findings, 1):
        query = (
            f"function {entry.get('function', '')} "
            f"line {entry['finding']['line']} "
            f"rule {entry['finding'].get('rule_id', '')}"
        )
        docs = _query_chroma(collection, query, embed_fn, n_results=n_results)
        if docs:
            content += f"### Finding #{i} — {entry.get('function', 'N/A')}\n"
            for doc in docs:
                lines  = doc.splitlines()
                target = entry['finding']['line'] - 1
                start  = max(0, target - 15)
                end    = min(len(lines), target + 15)
                snippet = "\n".join(
                    f"{k+1:4d} | {lines[k]}" for k in range(start, end)
                )
                content += f"```c\n{snippet}\n```\n\n"

    content += (
        "## Analysis Task\n"
        "For each finding using the code context above:\n"
        "1. **Executive Summary** - vulnerability class and affected function\n"
        "2. **Decision Table** - reachable? sanitized? Verdict\n"
        "3. **Remediation** - concrete fix\n"
        "4. **Conclusion** - risk level\n"
    )
    return content


# ---------------------------------------------------------------------------
# Ollama backend
# CHANGED: added chroma_host/chroma_port for remote ChromaDB in Docker,
#          added use_rag flag, unified embedding via ollama.embed().
# ---------------------------------------------------------------------------

def send_to_ollama(
    report_dir: Path,
    findings: List[Dict],
    model: str = "llama3.2",
    base_url: str = "http://localhost:11434",
    lang: str = "en",
    include_sources: bool = False,
    max_retries: int = 3,
    retry_delay: float = 2.0,
    timeout: int = DEFAULT_LLM_TIMEOUT,
    simplify_graphs: bool = True,
    use_rag: bool = False,
    rag_embed_model: str = "mxbai-embed-large",
    rag_n_results: int = 2,
    chroma_host: Optional[str] = None,
    chroma_port: int = 8000,
) -> str:
    """
    Send analysis to an Ollama server.

    RAG mode (--use-rag):
        1. Embed source files with Ollama embedding model (rag_embed_model).
        2. Store embeddings in ChromaDB (local or remote via chroma_host).
        3. For each finding, retrieve relevant code snippets.
        4. Build a compact prompt with only relevant snippets.

    Docker example:
        --ollama-url http://ollama-host:11434
        --use-rag
        --chroma-host chromadb-host
        --chroma-port 8000
    """
    # Wait for Ollama
    for attempt in range(1, max_retries + 1):
        try:
            requests.get(f"{base_url}/api/version", timeout=retry_delay).raise_for_status()
            print(f"[+] Ollama is up at {base_url}")
            break
        except requests.RequestException:
            print(f"  Attempt {attempt}/{max_retries}: waiting for Ollama at {base_url}...")
            if attempt == max_retries:
                raise ConnectionError(
                    f"Cannot connect to Ollama at {base_url} after {max_retries} attempts.\n"
                    f"Make sure Ollama is running: 'ollama serve'"
                )
            time.sleep(retry_delay)

    print(f"[+] Using Ollama model='{model}' lang='{lang}' rag={use_rag}")

    if use_rag:
        # Embedding function: calls Ollama /api/embeddings
        def ollama_embed(text: str) -> List[float]:
            resp = ollama.embed(model=rag_embed_model, input=text)
            raw  = resp.get('embeddings') or resp.get('data', [])[0]['embeddings']
            return raw[0] if isinstance(raw[0], list) else raw

        collection = _get_chroma_collection(
            report_dir, chroma_host=chroma_host, chroma_port=chroma_port
        )
        _add_to_chroma(collection, findings, report_dir, embed_fn=ollama_embed)
        full_prompt = (
            get_system_prompt(lang) + "\n\n"
            + _build_rag_content(report_dir, findings, collection,
                                 embed_fn=ollama_embed, n_results=rag_n_results)
        )
    else:
        full_prompt = (
            get_system_prompt(lang) + "\n\n"
            + _build_report_content(report_dir, findings,
                                    include_sources=include_sources,
                                    simplify_graphs=simplify_graphs)
        )

    est_tokens = len(full_prompt) // 4
    print(f"[+] Prompt: ~{len(full_prompt):,} chars (~{est_tokens:,} tokens)")

    response = requests.post(
        f"{base_url}/api/generate",
        json={"model": model, "prompt": full_prompt, "stream": False},
        timeout=timeout,
    )
    response.raise_for_status()

    analysis = response.json().get('response', '').strip()
    if not analysis:
        raise ValueError("Empty response from Ollama")

    out_path = report_dir / "ollama_analysis.md"
    out_path.write_text(analysis, encoding="utf-8")
    print(f"[+] Ollama analysis saved -> {out_path.name}")
    return str(out_path)


# ---------------------------------------------------------------------------
# llama-cpp backend
# CHANGED: added native RAG using llama-cpp embedding endpoint.
# Architecture: two llama-cpp servers on different ports:
#   - LLM server  (e.g. :8080) — qwen-coder or similar chat model
#   - Embed server (e.g. :8081) — nomic-embed-text or similar embed model
# Embeddings are fetched from the embed server via POST /v1/embeddings
# (OpenAI-compatible), stored in ChromaDB, then used to enrich the prompt.
# ---------------------------------------------------------------------------

def _llamacpp_embed(
    text: str,
    embed_url: str,
    api_key: str = "",
) -> List[float]:
    """
    Get text embedding from a llama-cpp-python embedding server.

    The server must be started with an embedding model, e.g.:
        python -m llama_cpp.server \
            --model nomic-embed-text-v1.5.Q4_K_M.gguf \
            --embedding true \
            --host 0.0.0.0 --port 8081

    Uses the OpenAI-compatible POST /v1/embeddings endpoint.
    """
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    resp = requests.post(
        f"{embed_url.rstrip('/')}/v1/embeddings",
        headers=headers,
        json={"model": "default", "input": text},
        timeout=60,
    )
    resp.raise_for_status()
    data = resp.json()
    # OpenAI format: {"data": [{"embedding": [...]}]}
    return data["data"][0]["embedding"]


def _check_llamacpp_server(base_url: str, api_key: str = "") -> bool:
    """Return True if the llama-cpp server at base_url responds."""
    for path in ["/health", "/v1/models"]:
        try:
            h = {"Authorization": f"Bearer {api_key}"} if api_key else {}
            r = requests.get(f"{base_url.rstrip('/')}{path}", headers=h, timeout=10)
            print(f"[+] llama-cpp OK at {base_url} (HTTP {r.status_code})")
            return True
        except requests.RequestException:
            continue
    return False


def send_to_llamacpp(
    report_dir: Path,
    findings: List[Dict],
    base_url: str,
    api_key: str = "",
    model: str = "default",
    lang: str = "en",
    max_tokens: int = 4096,
    temperature: float = 0.1,
    include_sources: bool = False,
    timeout: int = DEFAULT_LLM_TIMEOUT,
    simplify_graphs: bool = True,
    # RAG via llama-cpp embedding server
    use_rag: bool = False,
    embed_url: str = "",
    embed_api_key: str = "",
    rag_n_results: int = 2,
    chroma_host: Optional[str] = None,
    chroma_port: int = 8000,
) -> str:
    """
    Send analysis to a llama-cpp-python server (OpenAI-compatible API).

    RAG mode (--use-rag):
        Requires a second llama-cpp server running an embedding model.
        Set --llamacpp-embed-url to its address (e.g. http://host:8081).
        Embeddings are stored in ChromaDB (local or remote), then the most
        relevant code snippets are retrieved for each finding.

    Two-server Docker setup example:
        # LLM server (port 8080, qwen-coder)
        python -m llama_cpp.server \
            --model qwen2.5-coder-7b-q4.gguf \
            --host 0.0.0.0 --port 8080 --n_ctx 8192

        # Embed server (port 8081, nomic-embed-text)
        python -m llama_cpp.server \
            --model nomic-embed-text-v1.5.Q4_K_M.gguf \
            --embedding true \
            --host 0.0.0.0 --port 8081

    CLI:
        --mode llamacpp
        --llamacpp-url  http://llm-host:8080
        --use-rag
        --llamacpp-embed-url http://llm-host:8081
        --chroma-host chromadb-host      # optional: remote ChromaDB
    """
    if not _check_llamacpp_server(base_url, api_key):
        raise ConnectionError(
            f"Cannot reach llama-cpp LLM server at {base_url}.\n"
            f"Start: python -m llama_cpp.server --model <file.gguf> "
            f"--host 0.0.0.0 --port 8080 --n_ctx 8192"
        )

    system_prompt = get_system_prompt(lang)

    if use_rag:
        if not embed_url:
            raise ValueError(
                "--use-rag requires --llamacpp-embed-url pointing to the "
                "llama-cpp embedding server (e.g. http://host:8081)"
            )
        if not _check_llamacpp_server(embed_url, embed_api_key):
            raise ConnectionError(
                f"Cannot reach llama-cpp embed server at {embed_url}.\n"
                f"Start: python -m llama_cpp.server --model <embed.gguf> "
                f"--embedding true --host 0.0.0.0 --port 8081"
            )

        # Closure captures embed_url and embed_api_key
        def lc_embed(text: str) -> List[float]:
            return _llamacpp_embed(text, embed_url, embed_api_key)

        print(f"[+] RAG: indexing sources with embed server at {embed_url}...")
        collection = _get_chroma_collection(
            report_dir, chroma_host=chroma_host, chroma_port=chroma_port
        )
        _add_to_chroma(collection, findings, report_dir, embed_fn=lc_embed)
        analysis_content = _build_rag_content(
            report_dir, findings, collection,
            embed_fn=lc_embed, n_results=rag_n_results,
        )
    else:
        analysis_content = _build_report_content(
            report_dir, findings,
            include_sources=include_sources,
            simplify_graphs=simplify_graphs,
        )

    est_chars = len(system_prompt) + len(analysis_content)
    est_tokens = est_chars // 4
    print(f"[+] Prompt: ~{est_chars:,} chars (~{est_tokens:,} tokens)")
    if est_tokens > max_tokens * 0.8:
        print(
            f"  [!] Prompt (~{est_tokens} tok) > 80% of max_tokens ({max_tokens}).\n"
            f"      Options:\n"
            f"      1. Increase --n_ctx on LLM server and --llamacpp-max-tokens\n"
            f"      2. Use --use-rag (only relevant snippets sent)\n"
            f"      3. Use --max-findings N (limit findings sent to LLM)\n"
            f"      4. Use --semgrep-exclude (fewer rules = fewer findings)"
        )

    req_headers = {"Content-Type": "application/json"}
    if api_key:
        req_headers["Authorization"] = f"Bearer {api_key}"

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user",   "content": analysis_content},
        ],
        "max_tokens": max_tokens,
        "temperature": temperature,
        "stream": False,
    }

    print(f"[+] Sending analysis to llama-cpp ({base_url}), model='{model}', lang='{lang}', max-tokens='{max_tokens}'...")
    response = requests.post(
        f"{base_url.rstrip('/')}/v1/chat/completions",
        headers=req_headers,
        json=payload,
        timeout=timeout,
    )
    response.raise_for_status()

    data = response.json()
    finish = data.get("choices", [{}])[0].get("finish_reason", "")
    if finish == "length":
        print(
            "  [!] finish_reason=length: response was truncated!\n"
            "      Increase --n_ctx on LLM server and --llamacpp-max-tokens."
        )

    analysis = data["choices"][0]["message"]["content"].strip()
    if not analysis:
        raise ValueError("Empty response from llama-cpp server")

    out_path = report_dir / "llamacpp_analysis.md"
    out_path.write_text(analysis, encoding="utf-8")
    print(f"[+] llama-cpp analysis saved to {out_path.name}")
    return str(out_path)

def _truncate(text: str, max_chars: int, label: str = "") -> str:
    if len(text) <= max_chars:
        return text
    half = max_chars // 2
    marker = f"\n\n... [{label} TRUNCATED {len(text):,} → {max_chars:,} chars] ...\n\n"
    return text[:half] + marker + text[-half:]

def simplify_dot_graph(dot_content: str, max_nodes: int = MAX_DOT_NODES, max_edges: int = MAX_DOT_EDGES) -> str:
    try:
        graphs = pydot.graph_from_dot_file(io.StringIO(dot_content))
        if not graphs:
            return dot_content[:1000] + "\n... [GRAPH TOO COMPLEX]"
        
        graph = graphs[0]
        nodes = graph.get_nodes()
        edges = graph.get_edges()
        
        if len(nodes) <= max_nodes and len(edges) <= max_edges:
            return dot_content
        
        # Make simplified version
        simplified = pydot.Dot(graph_type='digraph')
        simplified.set_label(f"Simplified graph ({len(nodes)} nodes → {max_nodes})")
        
        # take first N nodes
        for node in nodes[:max_nodes]:
            simplified.add_node(node)
        
        # take only selected edges
        selected_names = {n.get_name() for n in nodes[:max_nodes]}
        edge_count = 0
        for edge in edges:
            if edge_count >= max_edges:
                break
            if edge.get_source() in selected_names and edge.get_destination() in selected_names:
                simplified.add_edge(edge)
                edge_count += 1
        
        return simplified.to_string()
    except:
        return dot_content[:2000] + "\n... [ERROR PARSING GRAPH]"

def _build_report_content(
    report_dir: Path, 
    findings: List[Dict],
    include_sources: bool = False,
    max_dot_chars: int = 4_000,
    max_src_chars: int = 3_000,
    simplify_graphs: bool = True,
    ) -> str:
    content = "# Security Analysis Report\n\n"
    # List all received files
    content += "## Files Received\n\n"
    for subdir in ["src", "callgraphs", "dot_slices"]:
        content += f"### {subdir}\n"
        for f in sorted((report_dir / subdir).glob("*")):
            if f.is_file():
                content += f"- {f.name}\n"
        content += "\n"

    # Semgrep findings table
    content += "## Semgrep Findings\n\n"

    if findings:
        content += "| # | File | Line | Function | Rule |\n"
        content += "|---|------|------|----------|------|\n"
        for i, e in enumerate(findings, 1):
            fn = e.get("function", "N/A")
            rule = e['finding'].get('rule_id', 'N/A')
            content += (
                f"| {i} | {Path(e['finding']['file']).name} | {e['finding']['line']} "
                f"| {fn} | {rule} |\n"
            )
        content += "\n"
    else:
        content += "_No findings to analyze._\n\n"

    # Embed call graphs
    cg_dir = report_dir / "callgraphs"
    if cg_dir.exists():
        dots = sorted(cg_dir.glob("*.dot"))
        if dots:
            content += "## Call Graphs\n\n"
            per = max(max_dot_chars // len(dots), 800)
            for cg in dots:
                raw = cg.read_text(errors='ignore')
                content += f"### {cg.name}\n```dot\n"
                content += _truncate(raw, per, cg.name)
                content += "\n```\n\n"

    # Embed CFG slices
    sl_dir = report_dir / "dot_slices"
    if sl_dir.exists():
        content += "## CFG Slices (Relevant Code Paths)\n\n"
        dots = sorted(sl_dir.glob("*.dot"))
        for sl in dots:
            raw = sl.read_text(errors='ignore')
            if simplify_graphs:
                raw = simplify_dot_graph(raw, max_nodes=30, max_edges=50)
            content += f"### {sl.name}\n```dot\n"
            content += _truncate(raw, max_dot_chars // 2, sl.name)
            content += "\n```\n\n"

    # Embed source files
    if include_sources:
        src_d = report_dir / "src"
        if src_d.exists():
            srcs = list(src_d.glob("*"))
            if srcs:
                content += "## Source Files (Key Snippets)\n\n"
                for src in srcs:
                    raw = src.read_text(errors='ignore')
                    # Show only found 
                    lines = raw.splitlines()
                    interesting_lines = set()
                    for entry in findings:
                        if Path(entry['finding']['file']).name == src.name:
                            line_no = entry['finding']['line']
                            start = max(0, line_no - 10)
                            end = min(len(lines), line_no + 10)
                            interesting_lines.update(range(start, end))
                    
                    if interesting_lines:
                        snippet = []
                        for i in sorted(interesting_lines):
                            snippet.append(f"{i+1:4d} | {lines[i]}")
                        content += f"### {src.name} (around findings)\n```c\n"
                        content += "\n".join(snippet)
                        content += "\n```\n\n"

    # Analysis instructions
    content += (
        "## Analysis Task\n"
        "For each finding, provide:\n"
        "1. **Executive Summary** - vulnerability type and affected function\n"
        "2. **Decision Table**\n\n"
        "| # | Function | Reachable? | Sanitized? | Verdict |\n"
        "|---|----------|------------|------------|---------|\n"
    )

    for i, entry in enumerate(findings, 1):
        content += f"| {i} | {entry.get('function', 'N/A')} | ? | ? | ? |\n"

    content += (
        "\nWhere:\n"
        "- **Reachable?** Can untrusted input reach this line?\n"
        "- **Sanitized?** Any validation/checks before vulnerable code?\n"
        "- **Verdict**: True Positive / False Positive / Manual Review\n\n"
        "3. **Conclusion** - Overall risk severity and remediation priorities\n"
    )
    return content

# ---------------------------------------------------------------------------
# GPT backend
# ---------------------------------------------------------------------------

def send_to_gpt(
        report_dir: Path, 
        findings: List[Dict],
        lang: str = "en",
        include_sources: bool = False,
        timeout: int = DEFAULT_LLM_TIMEOUT,
        simplify_graphs: bool = True,
    ) -> str:
    api_key = os.getenv('OPENAI_API_KEY')
    if not api_key:
        raise ValueError("OPENAI_API_KEY environment variable not set")
    
    print("[+] Sending analysis to ChatGPT, lang='{lang}'...")
    client = openai.OpenAI(api_key=api_key)
    analysis_content = _build_report_content(
        report_dir, findings, 
        include_sources=include_sources,
        simplify_graphs=simplify_graphs
        )
    system_prompt = get_system_prompt(lang)

    response = client.chat.completions.create(
        model="gpt-4.1",
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user","content": analysis_content}
        ],
        max_tokens=4000,
        temperature=0.1,
        timeout=timeout,
    )
        
    analysis = response.choices[0].message.content
    out_path = report_dir / 'gpt_analysis.md'
    out_path.write_text(analysis, encoding="utf-8")
    print(f"[+] GPT analysis saved -> {out_path.name}")
    return str(out_path)


# ---------------------------------------------------------------------------
# Local report
# ---------------------------------------------------------------------------

def generate_local_report(report_dir: Path, findings: list) -> str:
    print("[+] Generating local markdown report...")
    content = _build_report_content(report_dir, findings)
    content += (
        "\n---\n\n## Manual Analysis Template\n\n"
        "### Executive Summary\n[Your analysis here]\n\n"
        "### Detailed Analysis\n[Per-finding analysis here]\n\n"
        "### Conclusion\n[Overall risk assessment and recommendations]\n"
    )
    out_path = report_dir / 'local_analysis.md'
    out_path.write_text(content, encoding="utf-8")
    print(f"[+] Local report template saved to: {out_path.name}")
    return str(out_path)


# ---------------------------------------------------------------------------
# CLI argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Golem — automated C/C++ vulnerability discovery",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )

    # General
    parser.add_argument('project_dir', type=Path, help='Path to C/C++ project')

    # Semgrep
    semgrep_g = parser.add_argument_group('Semgrep options')
    semgrep_g.add_argument(
        '--semgrep-rules', type=Path, default=DEFAULT_SEMGREP_RULES_DIR,
        metavar='DIR',
        help='Path to Semgrep rules directory or config file')
    semgrep_g.add_argument(
        '--semgrep-output', default=DEFAULT_SEMGREP_OUTPUT,
        metavar='FILENAME',
        help='Semgrep JSON output filename (inside report dir)')
    semgrep_g.add_argument('--semgrep-exclude', action='append',
        dest='semgrep_exclude', default=[], metavar='PATTERN',
        help=(
            'Exclude a Semgrep rule by its full dotted ID (repeatable).\n'
            'The ID is the "check_id" field in Semgrep JSON output, e.g.:\n'
            '  opt.golem2.semgrep-rules.rules.generic.raptor-bad-words\n'
            'You can also pass a prefix to exclude all rules under it:\n'
            '  opt.golem2.semgrep-rules.rules.generic\n'
            'Passed directly to --exclude-rule in the semgrep command.'
        ),)
    
    # LLVM / .ll generation
    llvm_g = parser.add_argument_group('LLVM .ll generation options')
    llvm_g.add_argument(
        '--auto-ll', action='store_true',
        help='Auto-compile project sources to .ll with clang (no pre-built .ll needed)')
    llvm_g.add_argument(
        '--ll-dir', type=Path, default=None,
        metavar='DIR',
        help='Directory with pre-built .ll files (if not using --auto-ll). '
             'Defaults to <project_dir>')
    llvm_g.add_argument(
        '--include', action='append', dest='extra_includes', default=[],
        metavar='DIR',
        help='Extra -I include directory for clang (can be repeated)')
    llvm_g.add_argument(
        '--jobs', type=int, default=4,
        metavar='N',
        help='Parallel clang jobs for --auto-ll')
    llvm_g.add_argument(
        '--slice-depth', type=int, default=DEFAULT_SLICE_DEPTH,
        metavar='N',
        help='CFG backward/forward slice depth')

    # LLM backend mode
    llm_g = parser.add_argument_group('LLM backend options')
    llm_g.add_argument(
        '--mode', '-m', 
        choices=['local', 'gpt', 'ollama', 'llamacpp'], 
        default='local', 
        help='Analysis mode: local (generate template), ' \
        'gpt (send to GPT-4), ollama or llama-cpp (send to ll server)')
    llm_g.add_argument(
        '--lang',
        choices=list(LANG_PROMPTS.keys()),
        default='en',
        help='Language for LLM system prompt and output report')
    llm_g.add_argument('--include-sources', action='store_true', default=False,
                    help=(
                        'Include project sources to LLM prompt.\n'
                        'WARNING: it increase prompt size and token count.\n'
                        'Safely for GPT-4 or model with 32k+ context.\n'
                        'For local llama-cpp or Ollama with 4b-model dont use this flag.'
                    ))
    llm_g.add_argument(
        '--llm-timeout', type=int, default=DEFAULT_LLM_TIMEOUT,
        metavar='SECONDS',
        help='Timeout for LLM API calls (seconds)'
    )
    llm_g.add_argument(
        '--simplify-graphs', action='store_true', default=True,
        help='Simplify DOT graphs to reduce token usage (recommended)'
    )
    llm_g.add_argument(
        '--no-simplify-graphs', dest='simplify_graphs', action='store_false',
        help='Disable graph simplification (may increase token usage)'
    )
    llm_g.add_argument(
        '--max-findings', type=int, default=0, metavar='N',
        help=(
            'Analyze only first N findings (0 = all).\n'
            'USe for decrease token count.'
        )
    )

    # RAG options (shared by ollama and llamacpp)
    rag = parser.add_argument_group('RAG options (--use-rag)')
    rag.add_argument('--use-rag', action='store_true', default=False,
                     help=(
                         'Enable RAG: embed source files and retrieve relevant\n'
                         'snippets for each finding instead of sending full files.\n'
                         'For ollama: uses Ollama embed model (--rag-embed-model).\n'
                         'For llamacpp: uses separate embed server (--llamacpp-embed-url).'
                     ))
    rag.add_argument('--rag-n-results', type=int, default=2, metavar='N',
                     help='Number of RAG documents retrieved per finding')
    rag.add_argument('--chroma-host', default=None, metavar='HOST',
                     help=(
                         'Remote ChromaDB host for Docker deployments.\n'
                         'If not set, a local ChromaDB is used inside report_dir.\n'
                         'Example: --chroma-host chromadb-container'
                     ))
    rag.add_argument('--chroma-port', type=int, default=8000, metavar='PORT',
                     help='Remote ChromaDB port (default: 8000)')
    
    # Ollama
    ollama_g = parser.add_argument_group('Ollama options (--mode ollama)')
    ollama_g.add_argument(
        '--ollama-url', dest='ollama_url', default='http://localhost:11434', metavar='URL',
        help='Ollama server url')
    ollama_g.add_argument(
        '--ollama-model', default='llama3', metavar='MODEL', 
        help='Ollama model name')
    ollama_g.add_argument('--rag-embed-model', default='mxbai-embed-large', metavar='MODEL',
        help='Ollama embedding model for RAG (--use-rag with ollama)')

    # llama-cpp
    llamacpp_g = parser.add_argument_group('llama-cpp options (--mode llamacpp)')
    llamacpp_g.add_argument(
        '--llamacpp-url', default='http://localhost:8080', metavar='URL',
        help='llama-cpp-python server URL (OpenAI-compatible)')
    llamacpp_g.add_argument(
        '--llamacpp-key', default='', metavar='KEY',
        help='API key for llama-cpp server (if --api-key was set on server)')
    llamacpp_g.add_argument(
        '--llamacpp-model', default='default', metavar='MODEL',
        help='Model name to send in the request (for multi-model servers)')
    llamacpp_g.add_argument(
        '--llamacpp-max-tokens', type=int, default=4096, metavar='N',
        help='max_tokens for llama-cpp generation')
    llamacpp_g.add_argument(
        '--llamacpp-temperature', type=float, default=0.1, metavar='F',
        help='Temperature for llama-cpp generation')
    llamacpp_g.add_argument('--llamacpp-embed-url', default='', metavar='URL',
        help=(
            'llama-cpp embedding server URL for RAG (--use-rag).\n'
            'Run a second llama-cpp instance with an embedding model:\n'
            '  python -m llama_cpp.server \\\n'
            '    --model nomic-embed-text-v1.5.Q4_K_M.gguf \\\n'
            '    --embedding true --host 0.0.0.0 --port 8081\n'
            'Then: --llamacpp-embed-url http://host:8081'
        ))
    llamacpp_g.add_argument('--llamacpp-embed-key', default='', metavar='KEY',
        help='API key for the llama-cpp embedding server')

    # Output
    out_g = parser.add_argument_group('Output options')
    out_g.add_argument(
        '--report-dir', type=Path, default=None, metavar='DIR',
        help='Directory for all output artefacts (default: ./golem_report)')
    
    return parser

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) == 1:
        print("\x1b[93mNo arguments provided. Run with --help to see usage\x1b[0m")
        return
    
    parser = build_parser()
    args = parser.parse_args()

    project: Path = args.project_dir.resolve()
    cwd = Path.cwd()

    print(r"""
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣀⣀⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣾⣿⣿⣿⣿⣡⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢾⠿⢿⣿⣿⣿⣿⡿⠿⡷⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⢀⡀⣴⡄⢸⣀⣀⣈⣿⣿⣁⣀⣀⡇⢠⣦⣄⡀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠴⠾⠿⠿⠛⠃⠀⠛⠛⠛⠛⠛⠛⠛⠛⠀⠘⠛⠿⠿⠷⠦⠀⠀⠀⠀
⠀⠀⢀⣤⣤⣴⡆⢀⣶⣾⣿⣿⣷⣦⡀⢀⣴⣾⣿⣿⣷⣶⡀⢰⣦⣤⣤⡀⠀⠀
⠀⢠⣾⣿⣿⣿⠇⢸⣿⣿⣿⣿⣿⣿⡇⢸⣿⣿⣿⣿⣿⣿⡇⠸⣿⣿⣿⣷⡄⠀
⠀⠈⠛⣿⣿⣿⠀⠀⡉⠛⠿⠛⢉⣿⡇⢸⣿⡉⠛⠿⠛⢉⠀⠀⣿⣿⣿⣿⠁⠀
⠀⠀⣾⣿⣿⣿⠀⠀⢿⣷⣶⣿⣿⣿⡇⢸⣿⣿⣿⣄⣼⡿⠀⠀⣿⣿⣿⣿⠀⠀
⠀⠀⠘⢉⣉⣉⠀⠀⠸⣿⣿⣿⣿⣿⡇⢸⣿⣿⣿⣿⣿⠇⠀⠀⣉⣉⡉⠁⠀⠀
⠀⠀⠈⣿⣿⣿⡀⠀⠀⣄⣈⠉⠉⠙⠃⠘⠋⣉⣉⣁⣠⠀⠀⢀⣿⣿⣿⠀⠀⠀
⠀⠀⠀⢹⣿⣿⡇⠀⢠⣿⣿⣧⣾⣿⣿⣿⣿⣿⣿⣿⣿⡄⠀⢸⣿⣿⡏⠀⠀⠀
⠀⠀⠀⠘⣿⣿⣇⠀⢸⣿⣿⣿⣿⣿⠏⠹⣿⣿⣿⣿⣿⡇⠀⣸⣿⣿⠃⠀⠀⠀
⠀⠀⠀⠀⠛⠛⠋⠀⣸⣿⣿⣿⣿⠏⠀⠀⠹⣿⣿⡿⣿⣇⠀⠙⠃⠈⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠉⠉⠉⠉⠉⠀⠀⠀⠀⠉⠉⠀⠉⠉⠀⠀⠀⠀⠀⠀⠀⠀
""")
    print(f"\x1b[96mYou unleashed the clay monster 'Golem' upon '{project.name}'!\x1b[0m")

    # Directories
    report_dir = (args.report_dir or (cwd / 'golem_report')).resolve()
    callgraph_dir = report_dir / 'callgraphs'
    cfg_dir = report_dir / 'cfg'
    slices_dir = report_dir / 'dot_slices'
    ll_work_dir   = report_dir / 'll_files'

    # make folders
    for d in [report_dir, callgraph_dir, cfg_dir, slices_dir]:
        d.mkdir(parents=True, exist_ok=True)

    # Step 1 - generate .ll files
    if args.auto_ll:
        ll_work_dir.mkdir(exist_ok=True)
        generate_ll_for_project(
            project_dir=project,
            ll_output_dir=ll_work_dir,
            extra_include_dirs=args.extra_includes,
            jobs=args.jobs,
        )
        ll_search_root = ll_work_dir
    else:
        ll_search_root = args.ll_dir.resolve() if args.ll_dir else project

    # Step 2 - run Semgrep
    if not run_semgrep(project, report_dir,
                       args.semgrep_rules, args.semgrep_output,
                       exclude_rule_ids=args.semgrep_exclude
                       ):
        print("\x1b[91m[ERROR] Semgrep scan failed. Aborting.\x1b[0m")
        return
    findings = load_semgrep_results(report_dir / args.semgrep_output)
    print(f"\x1b[93m[+] Loaded {len(findings)} Semgrep findings.\x1b[0m")

    copy_source_files(findings, project, report_dir)

    for old in cfg_dir.glob('*.dot'):
        old.unlink()

    # Step 3 - graphs and slices
    summary: List[Dict] = []
    processed_ll: Set[Path] = set()

    for entry in findings:
        src_file = project / entry['finding']['file']
        func = entry['function'] or infer_function_name(src_file, entry['finding']['line'])
        if not func:
            print(f"  [!] Unknown function in {entry['finding']['file']}:"
                  f"{entry['finding']['line']}")
            summary.append(entry)
            continue
        entry['function'] = func

        ll = find_ll_file(entry['finding']['file'], ll_search_root,
                          project_dir=project)
        if not ll:
            print(f"  [!] No .ll found for {entry['finding']['file']} "
                  f"(use --auto-ll to generate automatically)")
            summary.append(entry)
            continue

        if ll not in processed_ll:
            try:
                cg = generate_graphs(ll, callgraph_dir, cfg_dir)
                processed_ll.add(ll)
            except subprocess.CalledProcessError as e:
                print(f"  [!] Graph generation failed for {ll.name}: {e}")
                summary.append(entry)
                continue
            #processed_ll.add(ll)
        else:
            # find already generated callgraph
            cg_candidates = list(callgraph_dir.glob(f"{ll.stem}*.dot"))
            cg = cg_candidates[0] if cg_candidates else callgraph_dir / f"{ll.stem}.ll.callgraph.dot"

        cfg_cands = list(cfg_dir.glob(f"*{func}.dot"))
        if not cfg_cands:
            print(f"  [!] No CFG .dot for function '{func}'")
            entry['callgraph'] = str(cg.relative_to(report_dir))
            summary.append(entry)
            continue

        sliced    = slice_cfg(cfg_cands[0], entry['finding']['line'], depth=args.slice_depth)
        out_slice = slices_dir / f"{func}_slice.dot"
        if sliced:
            out_slice.write_text(sliced)
        else:
            shutil.copy(cfg_cands[0], out_slice)

        entry['callgraph'] = str(cg.relative_to(report_dir))
        entry['cfg_slice'] = str(out_slice.relative_to(report_dir))
        summary.append(entry)

    (report_dir / 'rag_inputs.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(f"[+] rag_inputs.json: {len(summary)} entries")

    # Step 4. LLM Analyze
    # Optionally limit number of findings sent to LLM
    llm_summary = summary
    if args.max_findings and args.max_findings > 0 and len(summary) > args.max_findings:
        print(f"\x1b[93m[i] --max-findings {args.max_findings}: "
              f"trimming {len(summary)} → {args.max_findings} findings for LLM\x1b[0m")
        llm_summary = summary[:args.max_findings]

    print(f"\x1b[93m[*] Running LLM analysis (mode={args.mode}, lang={args.lang}, "
          f"findings={len(llm_summary)}, rag={args.use_rag})...\x1b[0m")
    report_path: Optional[str] = None
    
    try:
        if args.mode == 'gpt':
            report_path = send_to_gpt(
                report_dir, 
                llm_summary, 
                lang=args.lang,
                include_sources=args.include_sources,
                timeout=args.llm_timeout,
                simplify_graphs=args.simplify_graphs
                )
        elif args.mode == 'ollama':
            report_path = send_to_ollama(
                report_dir, llm_summary, 
                model=args.ollama_model,
                base_url=args.ollama_url,
                lang=args.lang,
                include_sources=args.include_sources,
                timeout=args.llm_timeout,
                simplify_graphs=args.simplify_graphs,
                use_rag=args.use_rag,
                rag_embed_model=args.rag_embed_model,
                rag_n_results=args.rag_n_results,
                chroma_host=args.chroma_host,
                chroma_port=args.chroma_port,
                )
        elif args.mode == 'llamacpp':
            report_path = send_to_llamacpp(
                report_dir, llm_summary,
                base_url=args.llamacpp_url,
                api_key=args.llamacpp_key,
                model=args.llamacpp_model,
                lang=args.lang,
                max_tokens=args.llamacpp_max_tokens,
                temperature=args.llamacpp_temperature,
                include_sources=args.include_sources,
                timeout=args.llm_timeout,
                simplify_graphs=args.simplify_graphs,
                use_rag=args.use_rag,
                embed_url=args.llamacpp_embed_url,
                embed_api_key=args.llamacpp_embed_key,
                rag_n_results=args.rag_n_results,
                chroma_host=args.chroma_host,
                chroma_port=args.chroma_port,
                )
        else: # local
            report_path = generate_local_report(report_dir, llm_summary)
            print("\x1b[93m[*] No super-intelligence (even AGI achieved in-house) have been passed.. just creating files and leaving!\x1b[0m")    

    except Exception as e:
        print(f"\x1b[91m[ERROR] LLM backend failed: {e}\x1b[0m")
        print("\x1b[93m[*] Falling back to local report generation...\x1b[0m")
        report_path = generate_local_report(report_dir, llm_summary)

    # Step 5. Copy result TODO use pandoc
    if report_path:
        report_name = Path(report_path).name
        dest = cwd / report_name
        try:
            shutil.copy2(report_path, dest)
            print(f"[+] Copied report to: {dest}")
        except Exception as e:
            print(f"[!] Failed to copy report to cwd: {e}")
        
        # original notification
        print(
            f"\x1b[92m[✔]\x1b[96m Golem\x1b[0m done! "
            f"Your report waits at: \x1b[92m./{report_name}\x1b[0m "
            f"(also in \x1b[92m{report_dir}/{report_name}\x1b[0m)"
        )  
    print("\x1b[92m[✔] Report is ready in 'golem_report'! Golem rests, security prevails.\x1b[0m")


if __name__ == '__main__':
    main()
