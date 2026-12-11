#!/usr/bin/env python3
"""
github_client.py — repo-xray v1.6.0 GitHub 只读 HTTP 客户端、私有缓存与递归目录树拉取器（纯标准库）。

安全保证：
  - 零第三方依赖，零 subprocess 调用，仅向 api.github.com / raw.githubusercontent.com 发只读 GET；
  - 跨主机或 HTTPS->HTTP 协议降级重定向自动剥离 Authorization 头；
  - 每用户私有缓存目录（POSIX 0700 + O_NOFOLLOW + 原子替换）；带 Token 时禁止缓存 /contents 与源码内容；
  - 使用 Git Trees `?recursive=1` 将整仓骨架压缩到 1 次 REST API 调用，遇 `truncated: true` 严格显式告警。
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import re
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from safety_rules import VERSION

GITHUB_API_BASE = "https://api.github.com"
RAW_GITHUB_BASE = "https://raw.githubusercontent.com"
USER_AGENT = f"repo-xray/{VERSION}"
DEFAULT_CACHE_TTL_SEC = 600
MAX_RAW_BYTES = 250_000
MAX_API_JSON_BYTES = 5_000_000

OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
CACHE_KEY_RE = re.compile(r"^[0-9a-f]{16,64}$")


class _SameHostAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """跨主机或 HTTPS->HTTP 协议降级重定向时剥离 Authorization 头，防止 Token 泄露。"""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_u = urllib.parse.urlparse(req.full_url)
        new_u = urllib.parse.urlparse(new_req.full_url)
        if old_u.netloc.lower() != new_u.netloc.lower() or old_u.scheme.lower() != new_u.scheme.lower():
            new_req.remove_header("Authorization")
            new_req.remove_header("authorization")
        return new_req


_HTTP_OPENER = urllib.request.build_opener(_SameHostAuthRedirectHandler())


def validate_owner_repo(raw: str) -> str:
    """严格校验 owner/repo 或 GitHub URL，拒绝路径穿越、查询串与异常片段。"""
    target = (raw or "").strip().strip("/")
    m = re.match(r"^https?://github\.com/([^/?#\s]+/[^/?#\s]+?)(?:\.git)?/?$", target)
    if m:
        target = m.group(1)
    if not OWNER_REPO_RE.fullmatch(target):
        raise ValueError(f"仓库格式不合法（应为标准 owner/repo，收到：{raw!r}）")
    _, repo_name = target.split("/", 1)
    if repo_name in {".", ".."} or ".." in repo_name:
        raise ValueError(f"仓库名称包含不安全片段：{raw!r}")
    return target


def cache_dir_path() -> Path:
    """返回每用户私有缓存目录，严禁使用共享 /tmp 固定目录防止投毒与符号链接覆写。"""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "").strip()
        if base:
            return Path(base) / "repo-xray" / "cache"
    else:
        xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
        if xdg:
            return Path(xdg) / "repo-xray"
    try:
        return Path.home() / ".cache" / "repo-xray"
    except Exception:
        uid = os.getuid() if hasattr(os, "getuid") else "user"
        return Path(tempfile.gettempdir()) / f"repo-xray-cache-{uid}"


def _ensure_safe_cache_dir(cdir: Path) -> bool:
    """校验缓存目录非符号链接、归当前用户所有且仅本用户可读写（POSIX 0700），不满足即禁用缓存。"""
    try:
        if cdir.is_symlink():
            return False
        if not cdir.exists():
            cdir.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(cdir, 0o700)
        st = os.lstat(cdir)
        if not stat.S_ISDIR(st.st_mode):
            return False
        if os.name == "posix":
            if st.st_uid != os.getuid():
                return False
            if (st.st_mode & 0o077) != 0:
                os.chmod(cdir, 0o700)
                st = os.lstat(cdir)
                if (st.st_mode & 0o077) != 0:
                    return False
        return True
    except Exception:
        return False


def read_cache(cache_key: str, ttl_sec: int, *, cdir: Path | None = None) -> dict[str, Any] | None:
    if ttl_sec <= 0 or not CACHE_KEY_RE.fullmatch(cache_key):
        return None
    cache_dir = cdir if cdir is not None else cache_dir_path()
    if not _ensure_safe_cache_dir(cache_dir):
        return None
    path = cache_dir / f"{cache_key}.json"
    if path.is_symlink():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None
        age = dt.datetime.now(dt.timezone.utc).timestamp() - st.st_mtime
        if age > ttl_sec:
            os.close(fd)
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            parsed = json.loads(fh.read())
        if not isinstance(parsed, dict):
            return None
        return parsed
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def write_cache(cache_key: str, payload: dict[str, Any], ttl_sec: int, *, cdir: Path | None = None) -> None:
    if ttl_sec <= 0 or not CACHE_KEY_RE.fullmatch(cache_key) or not isinstance(payload, dict):
        return
    cache_dir = cdir if cdir is not None else cache_dir_path()
    if not _ensure_safe_cache_dir(cache_dir):
        return
    target = cache_dir / f"{cache_key}.json"
    if target.is_symlink():
        return
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(dir=str(cache_dir), prefix=".tmp-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False))
        os.replace(tmp_name, str(target))
    except Exception:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _token_cache_scope(token: str | None) -> str:
    if not token:
        return "anon"
    return "tok:" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def _repo_meta_cache_key(owner_repo: str, token: str | None) -> str:
    scope = _token_cache_scope(token)
    return hashlib.sha256(f"repo_meta|{scope}|{owner_repo.lower()}".encode("utf-8")).hexdigest()[:32]


def cache_repo_meta(owner_repo: str, repo_meta: dict[str, Any], token: str | None, ttl_sec: int) -> None:
    """缓存 search 阶段拿到的公开仓元数据，供紧随其后的 inspect 复用（省 1 次 REST 配额）。"""
    if ttl_sec <= 0 or token or not isinstance(repo_meta, dict) or not owner_repo:
        return
    write_cache(_repo_meta_cache_key(owner_repo, token), {"repo_meta": repo_meta}, ttl_sec)


def read_cached_repo_meta(owner_repo: str, token: str | None, ttl_sec: int) -> dict[str, Any] | None:
    if ttl_sec <= 0 or token or not owner_repo:
        return None
    cached = read_cache(_repo_meta_cache_key(owner_repo, token), ttl_sec)
    if cached and isinstance(cached.get("repo_meta"), dict):
        return cached["repo_meta"]
    return None


def github_get_json(
    url: str,
    timeout: int,
    token: str | None,
    cache_ttl: int = DEFAULT_CACHE_TTL_SEC,
    accept: str = "application/vnd.github+json",
    allow_cache: bool = True,
) -> tuple[Any, dict[str, Any]]:
    is_contents_url = "/contents" in urllib.parse.urlparse(url).path
    effective_ttl = 0 if (not allow_cache or (token and is_contents_url)) else cache_ttl

    scope = _token_cache_scope(token)
    cache_key = hashlib.sha256(f"{scope}|{accept}|{url}".encode("utf-8")).hexdigest()[:32]
    if effective_ttl > 0:
        cached = read_cache(cache_key, effective_ttl)
        if cached is not None and "data" in cached and isinstance(cached.get("meta"), dict):
            meta = dict(cached["meta"])
            meta["from_cache"] = True
            return cached.get("data"), meta

    headers = {
        "Accept": accept,
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with _HTTP_OPENER.open(req, timeout=timeout) as resp:
            raw_bytes = resp.read(MAX_API_JSON_BYTES + 1)
            if len(raw_bytes) > MAX_API_JSON_BYTES:
                raise RuntimeError(f"GitHub API 响应体超过 {MAX_API_JSON_BYTES} B 上限，已中止读取")
            raw = raw_bytes.decode("utf-8", errors="replace")
            data = json.loads(raw)
            meta = {
                "url": url,
                "rate_remaining": resp.headers.get("X-RateLimit-Remaining", "unknown"),
                "rate_limit": resp.headers.get("X-RateLimit-Limit", "unknown"),
                "from_cache": False,
            }
            if effective_ttl > 0:
                write_cache(cache_key, {"data": data, "meta": meta}, effective_ttl)
            return data, meta
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        body_low = body.lower()
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        if exc.code == 429 or (exc.code == 403 and ("rate limit" in body_low or "secondary rate" in body_low or retry_after)):
            extra = f"（Retry-After={retry_after}s）" if retry_after else ""
            raise RuntimeError(
                f"GitHub 接口触发速率限制或二级限流{extra}（搜索 10 次/分，匿名读取 60 次/时）。"
                "可稍后重试、设置环境变量 GITHUB_TOKEN 提额，或复用已有缓存结果。"
            ) from exc
        if exc.code == 404:
            raise FileNotFoundError(f"GitHub 目标不存在 (404): {url}") from exc
        raise RuntimeError(f"GitHub API 返回 HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"无法连接 api.github.com（请检查网络或代理设置）: {exc.reason}") from exc


def fetch_raw_text(
    owner_repo: str,
    ref: str,
    file_path: str,
    timeout: int,
    cache_ttl: int = DEFAULT_CACHE_TTL_SEC,
    *,
    allow_cache: bool = True,
) -> tuple[str, bool, str, bool]:
    """
    通过 raw.githubusercontent.com 静态域名直拉公开文件内容（不携带 Token，不消耗 REST 配额）。
    返回 (text, from_cache, status, truncated)，其中 status ∈ {'ok', 'not_found', 'error'}。
    """
    owner, repo = owner_repo.split("/", 1)
    q_owner = urllib.parse.quote(owner, safe="")
    q_repo = urllib.parse.quote(repo, safe="")
    q_ref = "/".join(urllib.parse.quote(seg, safe="") for seg in ref.split("/"))
    q_path = urllib.parse.quote(file_path.lstrip("/"), safe="/")
    url = f"{RAW_GITHUB_BASE}/{q_owner}/{q_repo}/{q_ref}/{q_path}"

    is_immutable_sha = bool(COMMIT_SHA_RE.fullmatch(ref))
    effective_ttl = cache_ttl if (allow_cache and is_immutable_sha) else 0
    cache_key = hashlib.sha256(f"raw|{url}".encode("utf-8")).hexdigest()[:32]
    if effective_ttl > 0:
        cached = read_cache(cache_key, effective_ttl)
        if cached is not None and "text" in cached:
            return str(cached.get("text") or ""), True, "ok", bool(cached.get("truncated", False))

    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    try:
        with _HTTP_OPENER.open(req, timeout=timeout) as resp:
            raw_bytes = resp.read(MAX_RAW_BYTES + 1)
            truncated = len(raw_bytes) > MAX_RAW_BYTES
            if truncated:
                raw_bytes = raw_bytes[:MAX_RAW_BYTES]
            text = raw_bytes.decode("utf-8", errors="replace")
            if effective_ttl > 0:
                write_cache(cache_key, {"text": text, "truncated": truncated}, effective_ttl)
            return text, False, "ok", truncated
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "", False, "not_found", False
        return "", False, "error", False
    except Exception:
        return "", False, "error", False


def fetch_decoded_content(
    owner_repo: str,
    file_path: str,
    ref: str,
    timeout: int,
    token: str | None,
    cache_ttl: int,
) -> tuple[str, bool, str, bool]:
    """REST contents 兜底读取（强制绑定 ?ref，带 Token 时禁缓存），返回 (text, from_cache, status, truncated)。"""
    owner, repo = owner_repo.split("/", 1)
    q_owner = urllib.parse.quote(owner, safe="")
    q_repo = urllib.parse.quote(repo, safe="")
    q_path = urllib.parse.quote(file_path.lstrip("/"), safe="/")
    q_ref = urllib.parse.quote(ref, safe="")
    url = f"{GITHUB_API_BASE}/repos/{q_owner}/{q_repo}/contents/{q_path}?ref={q_ref}"
    is_immutable_sha = bool(COMMIT_SHA_RE.fullmatch(ref))
    try:
        data, meta = github_get_json(
            url,
            timeout=timeout,
            token=token,
            cache_ttl=cache_ttl if is_immutable_sha else 0,
            allow_cache=(is_immutable_sha and not token),
        )
    except FileNotFoundError:
        return "", False, "not_found", False
    except Exception:
        return "", False, "error", False

    if isinstance(data, dict) and data.get("encoding") == "base64" and data.get("content"):
        try:
            raw = base64.b64decode(data["content"])
        except Exception:
            return "", bool(meta.get("from_cache")), "error", False
        truncated = len(raw) > MAX_RAW_BYTES
        if truncated:
            raw = raw[:MAX_RAW_BYTES]
        return raw.decode("utf-8", errors="replace"), bool(meta.get("from_cache")), "ok", truncated
    return "", bool(meta.get("from_cache")), "error", False


def resolve_tag_commit_sha(owner_repo: str, tag_name: str, rest_get_fn: Any) -> str:
    """解析 Release Tag 指向的真实 Commit SHA（支持多层嵌套 annotated tag，最多解 3 层）。"""
    owner, repo = owner_repo.split("/", 1)
    q_owner = urllib.parse.quote(owner, safe="")
    q_repo = urllib.parse.quote(repo, safe="")
    q_tag = urllib.parse.quote(tag_name, safe="")
    try:
        ref_obj = rest_get_fn(f"{GITHUB_API_BASE}/repos/{q_owner}/{q_repo}/git/ref/tags/{q_tag}", allow_cache=False)
        if not isinstance(ref_obj, dict):
            return ""
        obj = ref_obj.get("object") or {}
        sha = str(obj.get("sha") or "")
        obj_type = str(obj.get("type") or "")
        for _ in range(3):
            if obj_type != "tag" or not sha:
                break
            tag_obj = rest_get_fn(f"{GITHUB_API_BASE}/repos/{q_owner}/{q_repo}/git/tags/{sha}", allow_cache=True)
            if not isinstance(tag_obj, dict):
                break
            inner = tag_obj.get("object") or {}
            next_sha = str(inner.get("sha") or "")
            if not next_sha:
                break
            sha = next_sha
            obj_type = str(inner.get("type") or "")
        return sha
    except Exception:
        return ""


def fetch_recursive_tree(
    repo_api: str,
    pinned_sha: str,
    rest_get_fn: Any,
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], list[dict[str, Any]], bool]:
    """
    1 次 REST 调用拉取全仓递归目录树 (`git/trees/{sha}?recursive=1`)。
    返回 (root_entries, sub_trees_map, all_blobs, tree_truncated)。
    若遇超大型仓库 `truncated: true`，回退拉取完整顶层树并置 `tree_truncated=True` 触发 INCOMPLETE + 盲探。
    """
    type_map = {"blob": "file", "tree": "dir", "commit": "submodule"}
    root_entries: list[dict[str, Any]] = []
    sub_trees: dict[str, list[dict[str, Any]]] = {}
    all_blobs: list[dict[str, Any]] = []
    tree_truncated = False

    tree_obj = rest_get_fn(f"{repo_api}/git/trees/{pinned_sha}?recursive=1", allow_cache=True)
    if not isinstance(tree_obj, dict) or not isinstance(tree_obj.get("tree"), list):
        raise RuntimeError("Git Trees API 返回非预期结构，无法可靠构建全仓目录树")

    tree_truncated = bool(tree_obj.get("truncated", False))
    for item in tree_obj["tree"]:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        path_str = str(item["path"])
        t = type_map.get(str(item.get("type") or "blob"), "file")
        sz = int(item.get("size") or 0)
        parts = path_str.split("/")
        if len(parts) == 1:
            root_entries.append({"name": parts[0], "type": t, "size": sz})
        elif len(parts) == 2:
            sub_trees.setdefault(parts[0], []).append({"name": parts[1], "type": t, "size": sz})
        if t == "file":
            all_blobs.append({"path": path_str, "size": sz})
        elif t == "submodule" and len(parts) >= 2:
            # 保留深层 submodule 线索
            if len(parts) > 2:
                sub_trees.setdefault(parts[0], []).append({"name": "/".join(parts[1:]), "type": "submodule", "size": 0})

    if tree_truncated:
        # 递归树被截断时，补拉非递归顶层树以确保根目录安全清单不漏
        try:
            top_obj = rest_get_fn(f"{repo_api}/git/trees/{pinned_sha}", allow_cache=True)
            if isinstance(top_obj, dict) and isinstance(top_obj.get("tree"), list):
                root_entries = [
                    {
                        "name": str(it["path"]),
                        "type": type_map.get(str(it.get("type") or "blob"), "file"),
                        "size": int(it.get("size") or 0),
                    }
                    for it in top_obj["tree"]
                    if isinstance(it, dict) and it.get("path")
                ]
        except Exception:
            pass

    return root_entries, sub_trees, all_blobs, tree_truncated
