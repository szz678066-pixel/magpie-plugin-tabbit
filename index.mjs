// magpie-plugin-tabbit — Tabbit 自研供应商插件（provider id: tabbit）
// 协议来源：公开开源项目只读研究（tabbit-api / tabbit-toy / tabbit2api），未参考任何 magpie 插件仓库。
// - HMAC 签名：x-signature = UUID，x-nonce = HMAC_SHA256(signKey, `${ts}.${uuid}.${sha256hex(body)}`)，x-timestamp = ts
// - 模型目录：GET /proxy/v1/model_config/models?a=0&scene=chat
// - 聊天主链路：POST /api/v3/chat/rooms → POST /api/v3/chat/rooms/{id}/join (SSE，等 snapshot_end)
//   → POST /api/v3/chat/rooms/{id}/runs → 读取 assistant_message_delta / event_message_chunk 到 run_completed
// - 回退链路：POST /api/v1/chat/completion（SSE message_chunk）
// 零第三方运行时依赖；本机 Cookie 解密仅用 node:sqlite + WebCrypto AES-GCM + PowerShell DPAPI（只读）。
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { launchChromeWindow } from "./chrome-login.mjs";

const execFileAsync = promisify(execFile);

const PROVIDER_ID = "tabbit";
const PROVIDER_NAME = "Tabbit";
const ORIGINS = { cn: "https://web.tabbit.com", global: "https://web.tabbit.ai" };
const CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36";
const REQ_CTX = Buffer.from("2.1.42(10201042)", "utf8").toString("base64");
// 开源项目内置默认 sign-key（通过 /chat/sign-key 在线获取失败时的兜底），按字符码构造避免混淆
const DEFAULT_SIGN_KEY = String.fromCharCode(
  102, 56, 100, 48, 101, 54, 97, 55, 51, 102, 56, 100, 52, 98, 49, 97,
  57, 99, 51, 100, 50, 101, 49, 102, 57, 97, 52, 98, 55, 99, 54, 100
);
const BATCH_DELETE_ACTION = "40c94dccf57c1f59cc29a71a683b2d9699f558a04f";
const MODELS_PATH = "/proxy/v1/model_config/models?a=0&scene=chat";
const QUOTA_PATH = "/api/v3/chat/quota";

// 静态兜底模型目录（未登录或目录接口暂时不可用时供模型选择器展示）
const STATIC_MODELS = {
  Default: { name: "Default（免费无限自动路由）", limit: { context: 200000, output: 32768 } },
  "Kimi-K3.2-Flash": { name: "Kimi-K3.2-Flash", limit: { context: 1000000, output: 32768 } },
  "DeepSeek-V4.1-Flash-1214": { name: "DeepSeek-V4.1-Flash-1214", limit: { context: 200000, output: 32768 } },
  "GLM-5.4": { name: "GLM-5.4", limit: { context: 1000000, output: 32768 } },
  "Qwen4-Max": { name: "Qwen4-Max", limit: { context: 262144, output: 32768 } },
  "GLM-5.3-Flash": { name: "GLM-5.3-Flash", limit: { context: 200000, output: 32768 } },
};

function dataDir() {
  const dir = process.env.TABBIT_DATA_DIR || "D:/MagpieData/tabbit";
  try { fs.mkdirSync(dir, { recursive: true }); } catch {}
  return dir;
}

const sleep = (ms, signal) =>
  new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener?.("abort", () => { clearTimeout(t); resolve(); }, { once: true });
  });

const sha256Hex = (s) => crypto.createHash("sha256").update(String(s), "utf8").digest("hex");
const hmacSha256Hex = (key, s) => crypto.createHmac("sha256", key).update(String(s), "utf8").digest("hex");

/** HMAC 请求签名头（逆向自网页端模块）：注意 x-signature 是 UUID、x-nonce 才是 HMAC 摘要。 */
function signHeaders(bodyStr, signKey = DEFAULT_SIGN_KEY) {
  const ts = String(Date.now());
  const sigUuid = crypto.randomUUID();
  const msg = `${ts}.${sigUuid}.${sha256Hex(bodyStr ?? "")}`;
  const nonce = hmacSha256Hex(signKey, msg);
  return { "x-timestamp": ts, "x-signature": sigUuid, "x-nonce": nonce };
}

/** Pro 指纹 unique-uuid（index 5 为默认浏览器标记位 '1'，缺了该位 premium 模型会报 492）。 */
function makeProUuid() {
  const hex = "0123456789abcdef";
  const tsPositions = [2, 7, 11, 14, 18, 21, 25, 28];
  const ts = Math.floor(Date.now() / 1000).toString(16).padStart(8, "0").slice(-8);
  const tsMap = new Map(tsPositions.map((p, i) => [p, ts[i]]));
  const others = hex.replace("1", "");
  let out = "";
  for (let i = 0; i < 32; i++) {
    if (i === 5) out += "1";
    else if (tsMap.has(i)) out += tsMap.get(i);
    else out += i % 2 ? others[crypto.randomInt(0, others.length)] : hex[crypto.randomInt(0, 16)];
  }
  return `${out.slice(0, 8)}-${out.slice(8, 12)}-${out.slice(12, 16)}-${out.slice(16, 20)}-${out.slice(20, 32)}`;
}

function baseHeaders(origin, cookie, refererPath = "/newtab") {
  return {
    Cookie: cookie,
    "User-Agent": CHROME_UA,
    Accept: "application/json",
    "Content-Type": "application/json",
    Origin: origin,
    Referer: `${origin}${refererPath}`,
    "x-req-ctx": REQ_CTX,
    "trace-id": crypto.randomUUID(),
    "unique-uuid": makeProUuid(),
  };
}

/** 解析 JWT payload（不验签，仅读取 exp / sub / id / email 等声明）。 */
function jwtClaims(token) {
  try {
    const parts = String(token || "").split(".");
    if (parts.length < 2) return null;
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (parts[1].length % 4)) % 4);
    return JSON.parse(Buffer.from(b64, "base64").toString("utf8"));
  } catch { return null; }
}

function jwtExpiresAtMs(token) {
  const exp = Number(jwtClaims(token)?.exp || 0);
  return exp > 0 ? exp * 1000 : undefined;
}

/** 归一化用户粘贴的 Cookie 或 token，输出 { cookie, token, origin, site }。 */
function parseCookieInput(raw, siteHint = "cn") {
  let text = String(raw ?? "").trim();
  if (!text) throw new Error("请粘贴 token JWT 或整段 Cookie 字符串");
  // curl 形式
  const curl = /cookie:\s*([^\r\n]+)/i.exec(text);
  if (curl) text = curl[1].trim().replace(/^['"]+|['"]+$/g, "");
  const map = new Map();
  if (text.startsWith("[") || text.startsWith("{")) {
    try {
      const j = JSON.parse(text);
      if (Array.isArray(j)) for (const c of j) { if (c?.name && c.value != null) map.set(c.name, String(c.value)); }
      else if (j && typeof j === "object") for (const [k, v] of Object.entries(j)) { if (v != null) map.set(k, String(v)); }
    } catch {}
  } else if (text.includes("=")) {
    // 支持从 DevTools 复制的整段或 key=value 列表；JWT 本身不含 ';'
    for (const part of text.split(";")) {
      const s = part.trim();
      const eq = s.indexOf("=");
      if (eq <= 0) continue;
      map.set(s.slice(0, eq).trim(), s.slice(eq + 1).trim());
    }
    if (!map.has("token")) {
      const m = /(?:^|[\s;])token=([^\s;]+)/.exec(text);
      if (m) map.set("token", m[1]);
    }
  } else {
    map.set("token", text.replace(/^Bearer\s+/i, ""));
  }
  const token = map.get("token") || "";
  if (!token.startsWith("eyJ") || token.split(".").length < 3) {
    throw new Error("未识别到有效的 Tabbit `token` JWT（应以 eyJ 开头且有三段）");
  }
  const claims = jwtClaims(token) || {};
  const uid = map.get("user_id") || claims.id || claims.sub || "";
  const sapisid = map.get("SAPISID") || map.get("SAPISID") || uid;
  if (uid) { map.set("user_id", String(uid)); map.set("SAPISID", String(sapisid || uid)); }
  map.set("managed", map.get("managed") || "tab_browser");
  if (!map.has("NEXT_LOCALE")) map.set("NEXT_LOCALE", "zh");
  const site = map.get("__site") === "global" || siteHint === "global" ? "global" : "cn";
  // 若输入包含 tabbit.ai 域名线索则用国际站
  const detectedSite = /tabbit\.ai/.test(String(raw)) && siteHint !== "cn" ? "global" : site;
  const ordered = ["token", "user_id", "SAPISID", "managed", "NEXT_LOCALE"];
  const rest = [...map.keys()].filter((k) => !ordered.includes(k) && k !== "__site");
  const cookie = [...ordered.filter((k) => map.has(k)), ...rest].map((k) => `${k}=${map.get(k)}`).join("; ");
  return { cookie, token, uid: String(uid || ""), site: detectedSite, origin: ORIGINS[detectedSite] || ORIGINS.cn };
}

function cookieFromAuth(auth) {
  if (!auth || typeof auth !== "object") return { cookie: "", token: "", origin: ORIGINS.cn, site: "cn" };
  const site = auth.metadata?.site === "global" ? "global" : "cn";
  const origin = auth.metadata?.baseURL || ORIGINS[site];
  if (auth.metadata?.cookie) {
    const c = String(auth.metadata.cookie);
    return { cookie: c, token: (/(?:^|;\s*)token=([^;]+)/.exec(c) || [])[1] || "", origin, site };
  }
  const r = String(auth.refresh || "").trim();
  if (r.includes("token=")) {
    return { cookie: r, token: (/(?:^|;\s*)token=([^;]+)/.exec(r) || [])[1] || "", origin, site };
  }
  // OAuth 槽的 refresh 直接存 JWT token 的情形
  const tok = r.startsWith("eyJ") ? r : String(auth.access || "").startsWith("eyJ") ? String(auth.access) : "";
  if (tok) {
    const claims = jwtClaims(tok) || {};
    const uid = auth.metadata?.userId || claims.id || claims.sub || "";
    const c = `token=${tok}${uid ? `; user_id=${uid}; SAPISID=${uid}` : ""}; managed=tab_browser; NEXT_LOCALE=zh`;
    return { cookie: c, token: tok, origin, site };
  }
  if (auth.access) {
    return { cookie: `token=${auth.access}`, token: String(auth.access), origin, site };
  }
  return { cookie: "", token: "", origin, site };
}

async function httpFetch(url, { method = "GET", headers = {}, body, signal, timeoutMs = 30_000 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const onAbort = () => ctrl.abort();
  signal?.addEventListener?.("abort", onAbort, { once: true });
  try {
    return await fetch(url, { method, headers, body, signal: ctrl.signal, redirect: "manual" });
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener?.("abort", onAbort);
  }
}

async function readJsonSafe(res) {
  const txt = await res.text().catch(() => "");
  let json = null;
  try { json = txt ? JSON.parse(txt) : null; } catch {}
  return { text: txt, json };
}

// sign-key 缓存（按站点 origin + 账号 Cookie 哈希隔离，30 分钟有效；并发共享一次拉取）
// 绝不跨账号共用 signKey，绝不共用可变的全局 headers/cookie。
const signKeyCache = new Map();
const signKeyInflight = new Map();
const signKeyKeyOf = (origin, cookie) => `${origin}|${sha256Hex(String(cookie || "")).slice(0, 32)}`;
async function getSignKey(origin, cookie, signal) {
  const ck = signKeyKeyOf(origin, cookie);
  const hit = signKeyCache.get(ck);
  if (hit && Date.now() - hit.at < 30 * 60_000) return hit.key;
  if (signKeyInflight.has(ck)) return signKeyInflight.get(ck);
  const task = (async () => {
    try {
      const res = await httpFetch(`${origin}/chat/sign-key`, { headers: baseHeaders(origin, cookie, "/newtab"), signal, timeoutMs: 10_000 });
      const txt = (await res.text()).trim();
      if (res.status === 200 && txt.length >= 8 && txt.length <= 128 && !/\s/.test(txt)) {
        signKeyCache.set(ck, { key: txt, at: Date.now() });
        return txt;
      }
    } catch {}
    return DEFAULT_SIGN_KEY;
  })().finally(() => { if (signKeyInflight.get(ck) === task) signKeyInflight.delete(ck); });
  signKeyInflight.set(ck, task);
  return task;
}

function parseModelRows(payload) {
  const candidates = payload?.models || payload?.data?.models || payload?.data?.list || payload?.models || (Array.isArray(payload?.data) ? payload.data : null);
  return Array.isArray(candidates) ? candidates : [];
}

function accessLabel(t) {
  if (t === "free_unlimited") return "免费无限";
  if (t === "free_metered") return "免费计量";
  if (t === "premium_only") return "Pro 专属";
  return "";
}

function rowToModel(m, prev) {
  const id = String(m.display_name || m.model_key || m.name || m.id || "").trim();
  if (!id) return null;
  const access = accessLabel(m.model_access_type);
  const context = Number(m.context_window || m.max_context || prev?.limit?.context || 200000);
  return {
    ...(prev || {}),
    id,
    name: access ? `${id}（${access}）` : id,
    limit: { context, output: Number(prev?.limit?.output || 32768) },
    reasoning: Boolean(m.support_thinking ?? prev?.reasoning ?? false),
    capabilities: {
      temperature: true,
      toolcall: m.supports_tools !== false,
      attachment: Boolean(m.supports_images),
      input: { text: true, image: Boolean(m.supports_images) },
      output: { text: true },
    },
  };
}

async function fetchCatalog(origin, cookie, signal, force = false) {
  const key = sha256Hex(`${origin}|${cookie}`);
  const hit = modelCatalogCache.get(key);
  if (!force && hit && Date.now() - hit.at < 5 * 60_000) return hit.models;
  const signKey = await getSignKey(origin, cookie, signal);
  const hdrs = { ...baseHeaders(origin, cookie), ...signHeaders("", signKey) };
  const res = await httpFetch(`${origin}${MODELS_PATH}`, { headers: hdrs, signal, timeoutMs: 20_000 });
  if (!res.ok) {
    const txt = await res.text().catch(() => "");
    throw Object.assign(new Error(`获取 Tabbit 模型目录失败（HTTP ${res.status}）：${txt.slice(0, 160)}`), { status: res.status, body: txt });
  }
  const { json } = await readJsonSafe(res);
  const rows = parseModelRows(json).filter((m) => m && !m.hidden && (m.display_name || m.model_key || m.name));
  const models = rows.map((m) => ({ displayName: m.display_name || m.model_key || m.name, access: m.model_access_type, raw: m }));
  modelCatalogCache.set(key, { models, at: Date.now() });
  return models;
}
const modelCatalogCache = new Map();

// ---------- SSE 解析与房间清理 ----------

async function* parseSSEStream(stream, signal) {
  const reader = stream.getReader();
  const decoder = new TextDecoder("utf-8");
  let buf = "";
  let eventName = "";
  let dataLines = [];
  const flush = () => {
    if (!eventName && !dataLines.length) return null;
    const ev = { event: eventName || "message_chunk", data: dataLines.join("\n") };
    eventName = "";
    dataLines = [];
    return ev;
  };
  try {
    for (;;) {
      if (signal?.aborted) break;
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const rawLine of lines) {
        const line = rawLine.replace(/\r$/, "");
        if (line === "") {
          const ev = flush();
          if (ev) yield ev;
          continue;
        }
        if (line.startsWith(":")) continue; // 心跳注释行
        if (line.startsWith("event:")) eventName = line.slice(6).trim();
        else if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
      }
    }
    const tail = flush();
    if (tail) yield tail;
  } finally {
    try { await reader.cancel(); } catch {}
    try { reader.releaseLock(); } catch {}
  }
}

function escapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/** 把 OpenAI messages 数组整理成适合 Tabbit 网页 Agent 单轮输入的完整上下文文本。 */
function messagesToPrompt(messages = []) {
  const parts = [];
  for (const m of messages || []) {
    if (!m || typeof m !== "object") continue;
    const role = m.role || "user";
    let text = "";
    if (typeof m.content === "string") text = m.content;
    else if (Array.isArray(m.content)) {
      const segs = [];
      for (const part of m.content) {
        if (part?.type === "text" && part.text) segs.push(part.text);
        else if (part?.type === "image_url" && part.image_url?.url) {
          const u = String(part.image_url.url);
          if (!u.startsWith("data:")) segs.push(`[图片: ${u}]`);
          else segs.push("[内嵌图片已省略：Tabbit 网页文本桥接仅支持图片链接]");
        }
      }
      text = segs.join("\n");
    }
    if (Array.isArray(m.tool_calls) && m.tool_calls.length) {
      const calls = m.tool_calls.map((c) => `${c.function?.name || "tool"}(${c.function?.arguments || ""})`).join("; ");
      text += `${text ? "\n" : ""}[调用工具: ${calls}]`;
    }
    if (!text.trim()) continue;
    if (role === "system" || role === "developer") parts.push(`【系统指令】\n${text}`);
    else if (role === "assistant") parts.push(`【助手此前回复】\n${text}`);
    else if (role === "tool") parts.push(`【工具返回】\n${text}`);
    else parts.push(`【用户】\n${text}`);
  }
  if (!parts.length) return "";
  if (parts.length === 1) return parts[0].replace(/^【用户】\n/, "");
  return `以下是一段多轮对话记录，请基于上下文继续回答最后一条用户消息：\n\n${parts.join("\n\n")}`;
}

function resolveModelName(requested, catalog) {
  const req = String(requested || "Default").trim();
  if (!catalog?.length) return req || "Default";
  if (/^tabbit\/default$/i.test(req) || req.toLowerCase() === "default") return "Default";
  for (const m of catalog) if (m.displayName.toLowerCase() === req.toLowerCase()) return m.displayName;
  // 兼容用户传 model_key
  for (const m of catalog) if (String(m.raw?.model_key || "").toLowerCase() === req.toLowerCase()) return m.displayName;
  return req;
}

function errorResponseFromUpstream(status, bodyText, headers = {}) {
  const rawText = String(bodyText || "");
  const isHtml = /<html|<!doctype html|cloudflare|aliyun.*captcha|<title>/i.test(rawText);
  const isWaf = /captcha|滑块|人机验证|安全验证|access denied|forbidden.*waf|challenge-platform/i.test(rawText);
  const outHeaders = { "Content-Type": "application/json" };
  const upstreamRa = headers?.get?.("retry-after");
  if (status === 429) {
    outHeaders["Retry-After"] = upstreamRa || "3600";
    outHeaders["X-Magpie-Sign-In"] = "kept";
    return new Response(JSON.stringify({ error: { message: `Tabbit 限流/配额耗尽（429）：${rawText.slice(0, 160)}`, type: "rate_limit_error", code: 429 } }), { status: 429, headers: outHeaders });
  }
  // 403（风控/WAF/权限/灰度拒绝）绝不转 401，也不把正文里的“未登录”字样当凭证失效：
  // 403 一律保号（kept）；WAF/HTML 风控页返回 503 让宿主按上游故障冷却换号。
  if (status === 403 || status === 503 && isHtml) {
    if (isHtml || isWaf) {
      outHeaders["X-Magpie-Sign-In"] = "kept";
      outHeaders["Retry-After"] = upstreamRa || "600";
      return new Response(JSON.stringify({ error: { message: `Tabbit 上游风控/人机验证拦截（HTTP ${status}），登录态保留，请稍后或手动网页验证后再试`, type: "rate_limit_error", code: status } }), { status: 503, headers: outHeaders });
    }
    outHeaders["X-Magpie-Sign-In"] = "kept";
    return new Response(JSON.stringify({ error: { message: `Tabbit 上游拒绝请求（HTTP 403，权限/风控限制，登录态保留）：${rawText.slice(0, 160)}`, type: "permission_error", code: 403 } }), { status: 403, headers: outHeaders });
  }
  // 仅 401（且非 HTML/WAF 页面）标登录失效
  if (status === 401 && !isHtml && !isWaf) {
    outHeaders["X-Magpie-Sign-In"] = "expired";
    return new Response(JSON.stringify({ error: { message: "Tabbit 登录已失效（401），请重新登录或重新导入 Cookie", type: "authentication_error", code: 401 } }), { status: 401, headers: outHeaders });
  }
  outHeaders["X-Magpie-Sign-In"] = "kept";
  return new Response(JSON.stringify({ error: { message: `Tabbit 上游返回 HTTP ${status}：${rawText.slice(0, 200)}`, type: "upstream_error", code: status } }), { status: status >= 400 ? status : 502, headers: outHeaders });
}

function openaiCompletionJson(model, content, reasoning) {
  return {
    id: `chatcmpl-${crypto.randomUUID().replace(/-/g, "")}`,
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model,
    choices: [{
      index: 0,
      message: { role: "assistant", content, ...(reasoning ? { reasoning_content: reasoning } : {}) },
      finish_reason: "stop",
    }],
    usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
  };
}

function openaiSseResponse(model, chunkIterator) {
  const enc = new TextEncoder();
  const id = `chatcmpl-${crypto.randomUUID().replace(/-/g, "")}`;
  const created = Math.floor(Date.now() / 1000);
  const frame = (delta, finish_reason = null) =>
    `data: ${JSON.stringify({ id, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta, finish_reason }] })}\n\n`;
  const stream = new ReadableStream({
    async start(controller) {
      try {
        controller.enqueue(enc.encode(frame({ role: "assistant" })));
        for await (const piece of chunkIterator) {
          if (piece.content || piece.reasoning) {
            controller.enqueue(enc.encode(frame({ ...(piece.content ? { content: piece.content } : {}), ...(piece.reasoning ? { reasoning_content: piece.reasoning } : {}) })));
          }
        }
        controller.enqueue(enc.encode(frame({}, "stop")));
        controller.enqueue(enc.encode("data: [DONE]\n\n"));
      } catch (e) {
        controller.enqueue(enc.encode(`data: ${JSON.stringify({ error: { message: String(e?.message || e).slice(0, 300), type: "upstream_error" } })}\n\n`));
        controller.enqueue(enc.encode("data: [DONE]\n\n"));
      } finally {
        try { controller.close(); } catch {}
      }
    },
  });
  return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache", "Connection": "keep-alive" } });
}

/** 异步可迭代事件队列：把后台 SSE 读取线程的事件按到达顺序推给消费者。 */
function makeAsyncQueue() {
  const items = [];
  const waiters = [];
  let closed = false;
  let err = null;
  return {
    push(item) {
      if (closed) return;
      const w = waiters.shift();
      if (w) w.resolve(item);
      else items.push(item);
    },
    close(error) {
      closed = true;
      err = error || null;
      while (waiters.length) {
        const w = waiters.shift();
        if (err) w.reject(err);
        else w.resolve({ done: true });
      }
    },
    next(timeoutMs) {
      if (items.length) {
        const it = items.shift();
        if (it && it.done) return Promise.resolve({ done: true });
        return Promise.resolve({ value: it, done: false });
      }
      if (closed) {
        if (err) return Promise.reject(err);
        return Promise.resolve({ done: true });
      }
      return new Promise((resolve, reject) => {
        const w = { resolve, reject, timer: null };
        if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
          w.timer = setTimeout(() => {
            const idx = waiters.indexOf(w);
            if (idx >= 0) waiters.splice(idx, 1);
            resolve({ timeout: true });
          }, timeoutMs);
        }
        const origResolve = w.resolve;
        w.resolve = (val) => { if (w.timer) clearTimeout(w.timer); origResolve(val); };
        waiters.push(w);
      }).then((it) => (it && it.timeout ? it : it && it.done ? { done: true } : { value: it, done: false }));
    },
  };
}

/** 后台启动 SSE 读取并写入队列，返回控制句柄。 */
function pumpSseStream(res, queue, signal) {
  const ctrl = new AbortController();
  const onAbort = () => { ctrl.abort(); queue.close(); };
  signal?.addEventListener?.("abort", onAbort, { once: true });
  const task = (async () => {
    try {
      for await (const ev of parseSSEStream(res.body, ctrl.signal)) {
        queue.push(ev);
      }
      queue.close();
    } catch (e) {
      if (!ctrl.signal.aborted) queue.close(e);
      else queue.close();
    } finally {
      signal?.removeEventListener?.("abort", onAbort);
    }
  })();
  return { stop: () => { try { ctrl.abort(); } catch {} }, task };
}

/** 从 SSE 事件里提取正文增量、思考增量、完成/失败信号。 */
function extractDeltaFromEvent(ev) {
  const raw = ev.data || "";
  if (raw === "[DONE]") return { content: "", done: true };
  let j = null;
  try { j = JSON.parse(raw); } catch { return {}; }
  const name = String(ev.event || "");
  if (name === "snapshot" || name === "snapshot_end") return {};
  const payload = j?.payload ?? j?.data ?? j;
  // v3 assistant_message_delta
  if (name === "assistant_message_delta" || (typeof payload?.delta === "string" && !payload?.chunk_type)) {
    return { content: typeof payload?.delta === "string" ? payload.delta : "" };
  }
  // 国内站 event_message_chunk / chunk_type 结构
  if (name === "event_message_chunk" || payload?.chunk_payload || payload?.chunk_type) {
    const ct = payload?.chunk_type || "";
    const cp = payload?.chunk_payload || {};
    if (ct === "thinking") return { reasoning: String(cp.reasoning_content || cp.content || "") };
    return { content: String(cp.content || "") };
  }
  // v1 message_chunk 等形态
  if (typeof payload?.content === "string" && (name === "message_chunk" || !name || name.includes("message"))) {
    return { content: payload.content };
  }
  if (typeof j?.delta === "string") return { content: j.delta };
  if (typeof j?.choices?.[0]?.delta?.content === "string") return { content: j.choices[0].delta.content };
  return {};
}

function isTerminalEvent(ev) {
  const name = String(ev.event || "");
  if (["run_completed", "run_failed", "run_error", "error"].includes(name)) {
    let runIdMatch = true;
    try {
      const j = JSON.parse(ev.data || "{}");
      if (name === "run_completed" && ev.expectedRunId && j?.payload?.run_id && j.payload.run_id !== ev.expectedRunId) runIdMatch = false;
    } catch {}
    return { terminal: runIdMatch, failed: name === "run_failed" || name === "run_error" || name === "error", detail: ev.data || "" };
  }
  return { terminal: false };
}

/** 尽力清理创建的临时房间，保持用户侧边栏干净。 */
async function cleanupRooms(origin, cookie, roomIds) {
  if (!roomIds?.length) return;
  try {
    await httpFetch(`${origin}/chat/new`, {
      method: "POST",
      headers: {
        ...baseHeaders(origin, cookie, "/chat/new"),
        Accept: "text/x-component",
        "Content-Type": "text/plain;charset=UTF-8",
        "Next-Action": BATCH_DELETE_ACTION,
      },
      body: JSON.stringify([roomIds.map(String)]),
      timeoutMs: 8000,
    });
  } catch {}
}

/**
 * 执行 Tabbit 聊天：返回 { chunks: AsyncGenerator<{content,reasoning}>, cleanup } 或 Response（上游直接报错）。
 * 优先 v3 rooms/join/runs，遇到 404 时回退 v1 /api/v1/chat/completion。
 */
async function openTabbitChat({ origin, cookie, model, prompt, signal }) {
  const signKey = await getSignKey(origin, cookie, signal);
  let roomId = null;
  let pump = null;

  // 1. 创建 v3 房间
  const createRes = await httpFetch(`${origin}/api/v3/chat/rooms`, {
    method: "POST",
    headers: baseHeaders(origin, cookie, "/newtab"),
    body: "{}",
    signal,
    timeoutMs: 20_000,
  }).catch((e) => { throw new Error(`创建 Tabbit 会话网络失败：${e?.message || e}`); });

  if (createRes.status !== 200) {
    const txt = await createRes.text().catch(() => "");
    if (createRes.status === 404) return openV1Fallback({ origin, cookie, signKey, model, prompt, signal, existingRoomId: null });
    return errorResponseFromUpstream(createRes.status, txt, createRes.headers);
  }
  const created = await readJsonSafe(createRes);
  roomId = created.json?.room_id || created.json?.chat_session_id || null;
  if (!roomId) {
    return errorResponseFromUpstream(502, "创建房间响应缺少 room_id", createRes.headers);
  }

  // 2. join SSE 并等待 snapshot_end
  const joinBody = JSON.stringify({
    page_instance_id: crypto.randomUUID(),
    device_id_hash: sha256Hex("magpie-plugin-tabbit"),
    surface: "session",
    supports_run_retry: true,
    last_event_id: null,
  });
  const joinRes = await httpFetch(`${origin}/api/v3/chat/rooms/${encodeURIComponent(roomId)}/join`, {
    method: "POST",
    headers: {
      ...baseHeaders(origin, cookie, `/session/${roomId}`),
      Accept: "text/event-stream",
      "Cache-Control": "no-cache",
      "X-Tabbit-AI-Captcha": "1",
      ...signHeaders(joinBody, signKey),
    },
    body: joinBody,
    signal,
    timeoutMs: 180_000,
  }).catch((e) => { throw new Error(`连接会话事件流网络失败：${e?.message || e}`); });

  if (!joinRes.ok || !(joinRes.headers.get("content-type") || "").includes("event-stream")) {
    const txt = await joinRes.text().catch(() => "");
    if (joinRes.status === 404) {
      await cleanupRooms(origin, cookie, [roomId]);
      return openV1Fallback({ origin, cookie, signKey, model, prompt, signal, existingRoomId: roomId });
    }
    await cleanupRooms(origin, cookie, [roomId]);
    return errorResponseFromUpstream(joinRes.status, txt, joinRes.headers);
  }

  const queue = makeAsyncQueue();
  pump = pumpSseStream(joinRes, queue, signal);

  // 等待 snapshot_end（15s 超时则继续尝试，某些站点可能不推该事件）
  const snapshotDeadline = Date.now() + 15_000;
  let snapshotSeen = false;
  while (!snapshotSeen && Date.now() < snapshotDeadline) {
    const remain = snapshotDeadline - Date.now();
    const res = await queue.next(remain);
    if (res?.timeout || res?.done) break;
    const ev = res?.value ?? res;
    if (ev?.event === "snapshot_end") snapshotSeen = true;
  }

  // 3. 提交 run（兼容 selected_model 数组/字符串两种上游形态）
  const cid = `tab_${crypto.randomUUID()}`;
  const mkRunBody = (selectedModel) => JSON.stringify({
    client_run_id: cid,
    client_message_id: cid,
    agent_plan_mode_enabled: true,
    supports_user_input_cards: true,
    input_payload: {
      task_name: "chat",
      content: prompt,
      parent_message_id: null,
      selected_model: selectedModel,
      references: [],
      metadatas: { html_content: `<p>${escapeHtml(prompt.slice(0, 8000))}</p>` },
      page_info_list: [],
      is_mobile: false,
      agent_mode: false,
      thinking: "low",
    },
  });

  let runsRes = null;
  let runsText = "";
  // 先尝试 selected_model 数组形态，400 时再退字符串形态（不同站点版本有差异）
  for (let attempt = 0; attempt < 2; attempt++) {
    const finalBody = mkRunBody(attempt === 0 ? [model] : model);
    runsRes = await httpFetch(`${origin}/api/v3/chat/rooms/${encodeURIComponent(roomId)}/runs`, {
      method: "POST",
      headers: {
        ...baseHeaders(origin, cookie, `/session/${roomId}`),
        "X-Tabbit-AI-Captcha": "1",
        ...signHeaders(finalBody, signKey),
      },
      body: finalBody,
      signal,
      timeoutMs: 30_000,
    }).catch((e) => { throw new Error(`提交模型运行失败：${e?.message || e}`); });
    runsText = await runsRes.text().catch(() => "");
    if (runsRes.status === 200 || runsRes.status === 409) break;
    if (runsRes.status === 400 && attempt === 0) continue; // 换 selected_model 字符串形态再试
    break;
  }

  if (!runsRes || (runsRes.status !== 200 && runsRes.status !== 409)) {
    try { pump.stop(); } catch {}
    await cleanupRooms(origin, cookie, [roomId]);
    if (runsRes?.status === 404) return openV1Fallback({ origin, cookie, signKey, model, prompt, signal, existingRoomId: roomId });
    return errorResponseFromUpstream(runsRes?.status || 502, runsText, runsRes?.headers);
  }
  let runId = cid;
  try { runId = JSON.parse(runsText)?.run_id || cid; } catch {}

  // 4. 组装增量消费迭代器（含超时与事件终态检测）
  const chunks = (async function* () {
    const deadline = Date.now() + 150_000;
    try {
      while (Date.now() < deadline) {
        const remain = Math.max(1000, deadline - Date.now());
        const next = await queue.next(remain);
        if (next?.timeout) throw new Error("Tabbit 模型响应超时（150s）");
        if (next?.done) break;
        const ev = next?.value;
        if (!ev) continue;
        ev.expectedRunId = runId;
        const term = isTerminalEvent(ev);
        if (term.failed) {
          const low = String(term.detail).toLowerCase();
          const err = new Error(/premium|membership|492/.test(low) ? "该模型为 Tabbit Pro 专属（或当前账号无会员权限）" : `Tabbit 运行失败：${String(term.detail).slice(0, 200)}`);
          err.kind = /premium|membership|492/.test(low) ? "premium" : "run_failed";
          throw err;
        }
        if (term.terminal) return;
        const d = extractDeltaFromEvent(ev);
        if (d.content || d.reasoning) yield { content: d.content || "", reasoning: d.reasoning || "" };
      }
    } finally {
      try { pump.stop(); } catch {}
      // 后台清理房间，不阻塞响应返回
      cleanupRooms(origin, cookie, [roomId]).catch(() => {});
    }
  })();

  return { chunks };
}

/** v1 回退：POST /api/v1/chat/completion（SSE message_chunk）。 */
async function openV1Fallback({ origin, cookie, signKey, model, prompt, signal, existingRoomId }) {
  let sessionId = existingRoomId || null;
  if (!sessionId) {
    const r = await httpFetch(`${origin}/panel/session`, {
      method: "POST",
      headers: { ...baseHeaders(origin, cookie, "/newtab"), Accept: "application/json" },
      body: "",
      signal,
      timeoutMs: 15_000,
    }).catch(() => null);
    if (r && r.ok) {
      const j = await r.json().catch(() => null);
      sessionId = j?.chat_session_id || null;
    }
    if (!sessionId) sessionId = crypto.randomUUID();
  }
  const bodyStr = JSON.stringify({
    chat_session_id: sessionId,
    message_id: null,
    content: prompt,
    selected_model: model,
    parallel_group_id: null,
    task_name: "chat",
    agent_mode: false,
    metadatas: { html_content: `<p>${escapeHtml(prompt.slice(0, 8000))}</p>` },
    references: [],
    entity: { key: "d41d8cd98f00b204e9800998ecf8427e", extras: { type: "tab", url: "" } },
  });
  const res = await httpFetch(`${origin}/api/v1/chat/completion`, {
    method: "POST",
    headers: {
      ...baseHeaders(origin, cookie, `/session/${sessionId}`),
      Accept: "text/event-stream",
      "Cache-Control": "no-cache",
      ...signHeaders(bodyStr, signKey),
    },
    body: bodyStr,
    signal,
    timeoutMs: 180_000,
  }).catch((e) => { throw new Error(`v1 回退请求网络失败：${e?.message || e}`); });
  if (!res.ok || !(res.headers.get("content-type") || "").includes("event-stream")) {
    const txt = await res.text().catch(() => "");
    return errorResponseFromUpstream(res.status, txt, res.headers);
  }
  const chunks = (async function* () {
    try {
      for await (const ev of parseSSEStream(res.body, signal)) {
        if (ev.data === "[DONE]") return;
        const term = isTerminalEvent(ev);
        if (term.failed) throw new Error(`Tabbit v1 运行失败：${String(term.detail).slice(0, 200)}`);
        if (term.terminal || ev.event === "message_end" || ev.event === "chat_end") return;
        const d = extractDeltaFromEvent(ev);
        if (d.content || d.reasoning) yield { content: d.content || "", reasoning: d.reasoning || "" };
      }
    } finally {
      cleanupRooms(origin, cookie, [sessionId]).catch(() => {});
    }
  })();
  return { chunks };
}

// ---------- 本机 Tabbit 浏览器 Cookie 只读解密 ----------

function powershellDpapiUnprotect(data) {
  const b64In = Buffer.from(data).toString("base64");
  const ps = [
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;",
    "$OutputEncoding=[System.Text.Encoding]::UTF8;",
    "Add-Type -AssemblyName System.Security;",
    `$bytes=[Convert]::FromBase64String('${b64In}');`,
    "$plain=[System.Security.Cryptography.ProtectedData]::Unprotect($bytes,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);",
    "[Convert]::ToBase64String($plain)",
  ].join(" ");
  return execFileAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], { encoding: "utf8", windowsHide: true, timeout: 15_000 })
    .then(({ stdout }) => Buffer.from(String(stdout).trim(), "base64"));
}

const masterKeyCache = new Map();
async function getChromiumMasterKey(userDataDir) {
  const cachedMasterKey = masterKeyCache.get(userDataDir);
  if (cachedMasterKey) return cachedMasterKey;
  const lsPath = path.join(userDataDir, "Local State");
  const ls = JSON.parse(fs.readFileSync(lsPath, "utf8"));
  const b64 = ls?.os_crypt?.encrypted_key;
  if (!b64) throw new Error("Local State 中缺少 os_crypt.encrypted_key");
  const raw = Buffer.from(b64, "base64");
  const blob = raw.subarray(0, 5).toString("ascii") === "DPAPI" ? raw.subarray(5) : raw;
  const plain = await powershellDpapiUnprotect(blob);
  if (!plain || plain.length !== 32) throw new Error(`DPAPI 解出的 master key 长度异常（${plain?.length || 0} 字节）`);
  masterKeyCache.set(userDataDir, plain);
  return plain;
}

async function decryptChromiumValue(val, masterKey, hostKey = "") {
  if (!val || !val.length) return "";
  const prefix = val.subarray(0, 3).toString("ascii");
  if (prefix === "v10" || prefix === "v11") {
    // Chromium v10 AES-256-GCM：nonce=val[3:15]，tag=末尾16字节
    const nonce = val.subarray(3, 15);
    const tag = val.subarray(val.length - 16);
    const ct = val.subarray(15, val.length - 16);
    const decipher = crypto.createDecipheriv("aes-256-gcm", masterKey, nonce);
    decipher.setAuthTag(tag);
    let plain = Buffer.concat([decipher.update(ct), decipher.final()]);
    // Chromium 130+ 在明文前 32 字节写入 SHA256(host_key) 摘要，精确匹配后剥离
    if (plain.length > 32 && hostKey) {
      const expected = crypto.createHash("sha256").update(hostKey, "utf8").digest();
      if (plain.subarray(0, 32).equals(expected)) plain = plain.subarray(32);
    }
    return plain.toString("utf8").replace(/\0+$/, "");
  }
  if (prefix === "v20") {
    throw new Error("该 Cookie 使用了 v20 App-Bound 加密，插件不提取 App-Bound 密钥；请改用「独立 Chrome 网页登录」或「粘贴 Cookie / token」");
  }
  // 非 v10 前缀：旧版 Chromium 直接 DPAPI 加密的 encrypted_value
  const plain = await powershellDpapiUnprotect(val);
  return plain.toString("utf8");
}

function tabbitUserDataCandidates() {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  return [
    process.env.TABBIT_USER_DATA_DIR,
    path.join(localAppData, "Tabbit Browser", "User Data"),
    path.join(localAppData, "Tabbit", "User Data"),
    path.join(localAppData, "Tabbit AI", "User Data"),
  ].filter(Boolean);
}

/** 从本机 Tabbit 浏览器只读提取 web.tabbit.com / web.tabbit.ai 的 Cookie。 */
async function readLocalTabbitCookies() {
  if (process.platform !== "win32") throw new Error("本机 Tabbit Cookie 读取目前支持 Windows 平台");
  const ud = tabbitUserDataCandidates().find((d) => { try { return fs.existsSync(path.join(d, "Local State")); } catch { return false; } });
  if (!ud) throw new Error("未在本机找到 Tabbit 浏览器用户数据目录（Local State），请使用「独立 Chrome 网页登录」或「粘贴 Cookie」");
  const masterKey = await getChromiumMasterKey(ud);

  let DatabaseSync;
  try { ({ DatabaseSync } = await import("node:sqlite")); } catch {
    throw new Error("当前运行时缺少 node:sqlite 模块（需 Node 22.5+ 或兼容 Bun），请改用其他登录方式");
  }

  const profiles = ["Default", ...(fs.readdirSync(ud).filter((n) => /^Profile \d+$/.test(n)))];
  const errors = [];
  for (const profile of profiles) {
    const ckPath = path.join(ud, profile, "Network", "Cookies");
    if (!fs.existsSync(ckPath)) continue;
    const tmp = path.join(dataDir(), `cookies-read-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}.db`);
    try {
      // 浏览器多窗口同时运行时 Cookies SQLite 可能被独占锁短暂占用：复制重试 3 次，失败只记录并尝试下一个 Profile
      let copied = false;
      for (let copyTry = 0; copyTry < 3 && !copied; copyTry++) {
        try {
          fs.copyFileSync(ckPath, tmp);
          copied = true;
        } catch (copyErr) {
          if (copyTry < 2) await sleep(400 * (copyTry + 1));
          else errors.push(`${profile}: Cookie 数据库复制失败（可能被浏览器占用）：${copyErr?.message || copyErr}`);
        }
      }
      if (!copied) continue;
      const db = new DatabaseSync(tmp, { readOnly: true });
      const rows = db.prepare("SELECT host_key, name, encrypted_value FROM cookies WHERE host_key LIKE '%tabbit.com' OR host_key LIKE '%tabbit.ai'").all();
      db.close();
      const byHost = new Map();
      for (const r of rows) {
        try {
          const val = await decryptChromiumValue(Buffer.from(r.encrypted_value), masterKey, r.host_key);
          if (!val) continue;
          const hk = String(r.host_key || "");
          if (!byHost.has(hk)) byHost.set(hk, new Map());
          byHost.get(hk).set(r.name, val);
        } catch (e) { errors.push(`${r.name}: ${e.message}`); }
      }
      // 按站点挑选 token 所在域名
      const siteMap = {};
      for (const site of ["cn", "global"]) {
        const domain = site === "cn" ? "web.tabbit.com" : "web.tabbit.ai";
        const m = byHost.get(domain) || (site === "cn" ? byHost.get(".tabbit.com") : byHost.get(".tabbit.ai"));
        if (!m || !m.get("token")) continue;
        const ordered = ["token", "user_id", "SAPISID", "managed", "NEXT_LOCALE"];
        const names = [...ordered.filter((n) => m.has(n)), ...[...m.keys()].filter((n) => !ordered.includes(n))];
        const cookie = names.map((n) => `${n}=${m.get(n)}`).join("; ");
        siteMap[site] = { cookie, token: m.get("token"), expiresAt: jwtExpiresAtMs(m.get("token")) };
      }
      return siteMap;
    } catch (e) {
      errors.push(`${profile}: ${e.message}`);
    } finally {
      for (const suffix of ["", "-wal", "-shm"]) {
        try { fs.rmSync(tmp + suffix, { force: true }); } catch {}
      }
    }
  }
  throw new Error(`本机 Tabbit Cookie 读取失败（${errors.slice(0, 3).join("；") || "未找到 token Cookie"}）。请改用「独立 Chrome 网页登录」或「粘贴 Cookie / token」`);
}

async function cdpDefaultCookieReader(port, timeoutMs = 5000) {
  const r = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(timeoutMs) });
  const ver = await r.json();
  const wsUrl = ver.webSocketDebuggerUrl;
  return new Promise((resolve, reject) => {
    const ws = new globalThis.WebSocket(wsUrl);
    const t = setTimeout(() => { try { ws.close(); } catch {} reject(new Error("CDP 超时")); }, timeoutMs);
    ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: "Storage.getCookies", params: {} }));
    ws.onmessage = (ev) => {
      try {
        const m = JSON.parse(typeof ev.data === "string" ? ev.data : String(ev.data));
        if (m.id === 1) { clearTimeout(t); try { ws.close(); } catch {} resolve(m.result?.cookies || []); }
      } catch {}
    };
    ws.onerror = () => { clearTimeout(t); try { ws.close(); } catch {} reject(new Error("CDP 连接失败")); };
  });
}

let chromeLauncher = (opts) => launchChromeWindow(opts);
let cdpCookieReader = cdpDefaultCookieReader;
const refreshInflight = new Map(); // key: cookie/token 哈希 -> Promise，refresh 单飞去重

function buildCredentialFromParsed(parsed, label, extraMeta = {}) {
  const exp = jwtExpiresAtMs(parsed.token);
  const expiresAt = exp && exp > Date.now() ? exp - 60_000 : Date.now() + 30 * 60_000;
  const claims = jwtClaims(parsed.token) || {};
  const uid = parsed.uid || String(claims.id || claims.sub || "");
  return {
    type: "success",
    access: parsed.token,
    refresh: parsed.cookie,
    expires: expiresAt,
    accountId: extraMeta.accountName || (uid ? `Tabbit ${uid.slice(0, 8)}` : label),
    email: claims.email || extraMeta.accountName || (uid ? `uid:${uid}` : "tabbit-user"),
    uid: uid || undefined,
    metadata: {
      site: parsed.site,
      baseURL: parsed.origin,
      cookie: parsed.cookie,
      ...(uid ? { userId: uid } : {}),
      ...(claims.name ? { displayName: String(claims.name) } : {}),
      ...extraMeta,
    },
  };
}

/** 检查 JWT 本地过期时间；若仍有效返回 true。 */
function tokenLocallyFresh(token) {
  const exp = jwtExpiresAtMs(token);
  return exp ? exp > Date.now() + 10_000 : true;
}

export async function TabbitPlugin(_input, _options) {
  return {
    async config(cfg) {
      cfg.provider ??= {};
      cfg.provider[PROVIDER_ID] = {
        ...(cfg.provider[PROVIDER_ID] || {}),
        name: PROVIDER_NAME,
        npm: "@ai-sdk/openai-compatible",
        api: ORIGINS.cn,
        models: { ...STATIC_MODELS, ...(cfg.provider[PROVIDER_ID]?.models || {}) },
      };
    },

    provider: {
      id: PROVIDER_ID,
      async models(p, { auth, signal } = {}) {
        const fallback = { ...STATIC_MODELS, ...(p?.models || {}) };
        if (!auth?.access && !auth?.refresh && !auth?.metadata?.cookie) return p?.models || STATIC_MODELS;
        try {
          const c = cookieFromAuth(auth);
          if (!c.cookie) return fallback;
          const catalog = await fetchCatalog(c.origin, c.cookie, signal);
          if (!catalog.length) return fallback;
          const out = {};
          for (const item of catalog) {
            const entry = rowToModel(item.raw, fallback[item.displayName]);
            if (entry) out[entry.id] = entry;
          }
          return Object.keys(out).length ? out : fallback;
        } catch {
          return fallback;
        }
      },
    },

    auth: {
      provider: PROVIDER_ID,

      methods: [
        // 方式 1：独立 Google Chrome 网页登录，CDP 轮询 token Cookie
        {
          type: "oauth",
          label: "独立 Chrome 网页登录 Tabbit（推荐，不过期自动关窗）",
          prompts: [
            {
              type: "select",
              key: "site",
              message: "选择 Tabbit 站点",
              options: [
                { label: "国内站 web.tabbit.com（推荐）", value: "cn" },
                { label: "国际站 web.tabbit.ai", value: "global" },
              ],
            },
          ],
          async authorize(inputs) {
            const site = inputs?.site === "global" ? "global" : "cn";
            const origin = ORIGINS[site];
            const win = await chromeLauncher({ startUrl: `${origin}/login`, namespace: "tabbit", rootDir: dataDir() });
            const cookiePromise = (async () => {
              const deadline = Date.now() + 5 * 60_000;
              try {
                while (Date.now() < deadline) {
                  if (win.child && win.child.exitCode !== null) throw new Error("Google Chrome 窗口已被手动关闭，登录未完成");
                  let cookies = [];
                  try { cookies = await cdpCookieReader(win.port, 5000); } catch {}
                  const cm = new Map();
                  for (const c of cookies) {
                    if (String(c.domain || "").includes("tabbit")) cm.set(c.name, String(c.value || ""));
                  }
                  const tok = cm.get("token") || "";
                  if (tok.startsWith("eyJ") && tokenLocallyFresh(tok)) {
                    const exp = jwtExpiresAtMs(tok);
                    // 排除访客短 token：要求有效 JWT 至少 5 分钟寿命且带 user_id 或 sub/id
                    const claims = jwtClaims(tok) || {};
                    if ((exp && exp - Date.now() > 5 * 60_000) && (claims.sub || claims.id || cm.get("user_id"))) {
                      const ordered = ["token", "user_id", "SAPISID", "managed", "NEXT_LOCALE"];
                      const names = [...ordered.filter((n) => cm.has(n)), ...[...cm.keys()].filter((n) => !ordered.includes(n))];
                      const cookie = names.map((n) => `${n}=${cm.get(n)}`).join("; ");
                      try { await win.close(); } catch {}
                      return parseCookieInput(cookie, site);
                    }
                  }
                  await sleep(1500);
                }
                throw new Error("等待 Tabbit 网页登录超时（5 分钟未检测到有效 token Cookie）");
              } catch (e) {
                try { await win.close(); } catch {}
                throw e;
              }
            })();
            return {
              url: "",
              instructions: `已打开独立 Google Chrome 窗口（非默认浏览器 Edge）访问 ${origin}。请完成登录，检测到登录 token 后窗口会自动关闭。`,
              method: "auto",
              opened: true,
              async callback() {
                try {
                  const parsed = await cookiePromise;
                  // 在线验证一次模型目录/配额（401 代表 token 无效）
                  await verifyTokenOrThrow(parsed);
                  return buildCredentialFromParsed(parsed, "Chrome 登录", { source: "chrome-login" });
                } finally {
                  if (win && typeof win.close === "function") { try { await win.close(); } catch {} }
                }
              },
            };
          },
        },

        // 方式 2：读取本机 Tabbit 浏览器 Cookie（只读本地加密库 + DPAPI/AES-GCM 解密）
        {
          type: "oauth",
          label: "读取本机 Tabbit 浏览器 Cookie（免开浏览器，本机已登录 Tabbit 时可用）",
          prompts: [
            {
              type: "select",
              key: "site",
              message: "读取哪个站点的 Cookie",
              options: [
                { label: "国内站 web.tabbit.com", value: "cn" },
                { label: "国际站 web.tabbit.ai", value: "global" },
              ],
            },
          ],
          async authorize(inputs) {
            const site = inputs?.site === "global" ? "global" : "cn";
            return {
              url: "",
              instructions: "正在只读读取本机 Tabbit 浏览器 Cookie 数据库并用 DPAPI/AES-GCM 解密 token（不会修改浏览器文件）…",
              method: "auto",
              opened: true,
              async callback() {
                const siteMap = await readLocalTabbitCookies();
                const entry = siteMap[site];
                if (!entry) throw new Error(`本机 Tabbit 浏览器中没有 ${ORIGINS[site]} 的 token Cookie，请先在 Tabbit 浏览器里登录对应站点`);
                const parsed = parseCookieInput(entry.cookie, site);
                if (!tokenLocallyFresh(parsed.token)) {
                  throw new Error(`本机 Tabbit 浏览器中的 token 已于 ${new Date(jwtExpiresAtMs(parsed.token)).toLocaleString("zh-CN")} 过期。请在 Tabbit 浏览器里重新登录后再导入，或直接用「独立 Chrome 网页登录」`);
                }
                await verifyTokenOrThrow(parsed);
                return buildCredentialFromParsed(parsed, "本机 Tabbit Cookie", { source: "local-browser" });
              },
            };
          },
        },

        // 方式 3：粘贴 Cookie 或 token JWT 登录
        {
          type: "oauth",
          label: "粘贴 Cookie / token 登录（手动复制 token 或整段 Cookie）",
          prompts: [
            {
              type: "password",
              key: "cookie",
              message: "Tabbit token（eyJ…）或整段 Cookie（含 token=...; user_id=...; SAPISID=...）",
              placeholder: "token=eyJhbGciOi... 或直接粘贴 eyJ… JWT",
              validate: (v) => (String(v || "").trim() ? undefined : "必填"),
            },
            {
              type: "select",
              key: "site",
              message: "该 Cookie 所属站点",
              options: [
                { label: "国内站 web.tabbit.com", value: "cn" },
                { label: "国际站 web.tabbit.ai", value: "global" },
              ],
            },
          ],
          async authorize(inputs) {
            const site = inputs?.site === "global" ? "global" : "cn";
            const parsed = parseCookieInput(inputs?.cookie, site);
            if (!tokenLocallyFresh(parsed.token)) {
              throw new Error(`粘贴的 token 已过期（exp=${new Date(jwtExpiresAtMs(parsed.token)).toISOString()}），请重新获取`);
            }
            return {
              url: "",
              instructions: "正在在线校验粘贴的 Tabbit Cookie / token…",
              method: "auto",
              opened: true,
              async callback() {
                await verifyTokenOrThrow(parsed);
                return buildCredentialFromParsed(parsed, "粘贴 Cookie", { source: "paste-cookie" });
              },
            };
          },
        },
      ],

      async refresh(auth) {
        if (!auth || typeof auth !== "object") return auth;
        // 纯本机 Cookie / 粘贴 token 都没有官方 OAuth refresh token；仅本机浏览器来源且浏览器仍登录时可自动重取
        if (auth.metadata?.source === "local-browser") {
          const site = auth.metadata?.site === "global" ? "global" : "cn";
          try {
            const siteMap = await readLocalTabbitCookies();
            const entry = siteMap[site];
            if (entry && tokenLocallyFresh(entry.token)) {
              const curTok = cookieFromAuth(auth).token;
              if (entry.token !== curTok) {
                const parsed = parseCookieInput(entry.cookie, site);
                return buildCredentialFromParsed(parsed, "本机 Tabbit Cookie 自动续期", { source: "local-browser" });
              }
            }
          } catch (e) {
            // 读本地失败：若当前 token 还没过期就继续沿用（kept），绝不误判 expired
            const cur = cookieFromAuth(auth);
            if (cur.token && tokenLocallyFresh(cur.token)) return { ...auth, signIn: "kept" };
            return { ...auth, signIn: "kept" };
          }
        }

        const c = cookieFromAuth(auth);
        const curToken = c.token || String(auth.access || "");
        if (!curToken) return { ...auth };

        // 进程内单飞 Map：同一 token 并发续期/探测共享一次请求
        const lockKey = sha256Hex(curToken);
        if (refreshInflight.has(lockKey)) return refreshInflight.get(lockKey);

        const task = (async () => {
          try {
            // 本地 JWT 已过期且无 local-browser 新 token 可换 → 直接报过期（无需打上游）
            const localExp = jwtExpiresAtMs(curToken);
            if (localExp && localExp <= Date.now()) {
              throw Object.assign(new Error("Tabbit token（JWT）已过期，无可自动续期的 refresh token，请重新登录或重新导入 Cookie"), { signIn: "expired" });
            }
            const r = await probeTokenStatus(c.origin, c.cookie);
            if (r.status === 401 || r.explicitAuthInvalid) {
              throw Object.assign(new Error("Tabbit 登录态已被上游拒绝（401），请重新登录"), { signIn: "expired" });
            }
            if (r.ok) {
              // token 仍有效：仅刷新 expires 提示，保持 Cookie 不变
              return { ...auth, expires: localExp ? localExp - 60_000 : Number(auth.expires || Date.now() + 3600_000) };
            }
            // 403（风控/权限）、429（限流）、5xx、网络超时：一律 kept
            return { ...auth, signIn: "kept" };
          } finally {
            // 清理在 promise finally 外层处理
          }
        })().finally(() => {
          if (refreshInflight.get(lockKey) === task) refreshInflight.delete(lockKey);
        });
        refreshInflight.set(lockKey, task);
        return task;
      },

      async loader(getAuth) {
        return {
          baseURL: ORIGINS.cn,
          apiKey: "tabbit",
          async fetch(input, init = {}) {
            const rawUrl = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url || "";
            const pathname = (() => { try { return new URL(rawUrl, ORIGINS.cn).pathname; } catch { return ""; } })();
            const method = String(init.method || (input instanceof Request ? input.method : "GET")).toUpperCase();

            if (/\/models$/.test(pathname) && method === "GET") {
              const a = (await getAuth().catch(() => null)) || {};
              const c = cookieFromAuth(a);
              try {
                const catalog = c.cookie ? await fetchCatalog(c.origin, c.cookie, init.signal) : [];
                const data = (catalog.length ? catalog : Object.keys(STATIC_MODELS).map((k) => ({ displayName: k, access: "", raw: { display_name: k } })))
                  .map((m) => ({ id: m.displayName, object: "model", created: Math.floor(Date.now() / 1000), owned_by: "tabbit" }));
                return new Response(JSON.stringify({ object: "list", data }), { status: 200, headers: { "Content-Type": "application/json" } });
              } catch (e) {
                return errorResponseFromUpstream(e.status || 502, e.message);
              }
            }

            if (!/\/chat\/completions$/.test(pathname) || method !== "POST") {
              return new Response(JSON.stringify({ error: { message: "Tabbit 插件仅提供 /chat/completions 与 /models", type: "invalid_request_error" } }), { status: 404, headers: { "Content-Type": "application/json" } });
            }

            let chat;
            try { chat = JSON.parse(typeof init.body === "string" ? init.body : await new Response(input.body || init.body || "{}").text()); } catch { chat = null; }
            if (!chat || !Array.isArray(chat.messages)) {
              return new Response(JSON.stringify({ error: { message: "请求体不是合法的 OpenAI Chat Completions JSON", type: "invalid_request_error" } }), { status: 400, headers: { "Content-Type": "application/json" } });
            }

            const auth = (await getAuth().catch(() => null)) || {};
            const c = cookieFromAuth(auth);
            if (!c.token && !c.cookie) {
              return new Response(JSON.stringify({ error: { message: "未登录 Tabbit，请先完成授权", type: "authentication_error" } }), { status: 401, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "expired" } });
            }
            const prompt = messagesToPrompt(chat.messages);
            if (!prompt.trim()) {
              return new Response(JSON.stringify({ error: { message: "messages 中没有可发送的文本内容", type: "invalid_request_error" } }), { status: 400, headers: { "Content-Type": "application/json" } });
            }

            // 解析模型名（优先匹配动态目录 display_name）
            let catalog = null;
            try { catalog = c.cookie ? await fetchCatalog(c.origin, c.cookie, init.signal) : null; } catch {}
            const model = resolveModelName(chat.model, catalog);
            const wantsStream = chat.stream !== false;

            try {
              const result = await openTabbitChat({ origin: c.origin, cookie: c.cookie, model, prompt, signal: init.signal });
              if (result instanceof Response) return result;
              return wantsStream
                ? openaiSseResponse(chat.model || model, result.chunks)
                : await (async () => {
                    let text = "";
                    let reasoning = "";
                    try {
                      for await (const piece of result.chunks) { text += piece.content || ""; reasoning += piece.reasoning || ""; }
                    } catch (e) {
                      return new Response(JSON.stringify({ error: { message: String(e?.message || e), type: "upstream_error" } }), { status: e?.kind === "premium" ? 403 : 502, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "kept" } });
                    }
                    if (!text.trim() && !reasoning.trim()) {
                      return new Response(JSON.stringify({ error: { message: "Tabbit 返回了空回复", type: "upstream_error" } }), { status: 502, headers: { "Content-Type": "application/json" } });
                    }
                    return new Response(JSON.stringify(openaiCompletionJson(chat.model || model, text, reasoning)), { status: 200, headers: { "Content-Type": "application/json" } });
                  })();
            } catch (e) {
              return new Response(JSON.stringify({ error: { message: `Tabbit 请求失败：${String(e?.message || e).slice(0, 300)}`, type: "upstream_error" } }), { status: 502, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "kept" } });
            }
          },
        };
      },

      async usage(getAuth) {
        const auth = (await getAuth().catch(() => null)) || {};
        const c = cookieFromAuth(auth);
        if (!c.cookie && !c.token) return { error: "未登录 Tabbit", signIn: "kept", windows: [] };
        try {
          const r = await httpFetch(`${c.origin}${QUOTA_PATH}`, { headers: baseHeaders(c.origin, c.cookie), timeoutMs: 15_000 });
          if (r.status === 401) return { error: "Tabbit 登录已失效（401），请重新登录", signIn: "expired", windows: [] };
          if (!r.ok) {
            const msg = r.status === 429 ? "查询配额触发限流（429）" : r.status === 403 ? "上游拒绝配额查询（403，可能是风控或权限限制，登录态保留）" : `配额接口返回 HTTP ${r.status}`;
            return { error: msg, signIn: "kept", windows: [] };
          }
          const { json } = await readJsonSafe(r);
          let catalogCount = 0;
          let unlimitedCount = 0;
          try {
            const cat = await fetchCatalog(c.origin, c.cookie);
            catalogCount = cat.length;
            unlimitedCount = cat.filter((m) => m.access === "free_unlimited").length;
          } catch {}

          const available = json?.available;
          const cycleEnd = json?.current_cycle_end || json?.cycle_end || json?.reset_at;
          const planText = json?.plan || json?.tier || json?.membership || json?.subscription || "";
          const windows = [];
          if (typeof available === "boolean") {
            windows.push({
              name: "周期配额状态",
              used: available ? 0 : 100,
              remaining: available ? 100 : 0,
              aside: true,
              display: available
                ? `配额可用${cycleEnd ? `（周期截止 ${formatTimeSafe(cycleEnd)}）` : ""}`
                : "当前周期配额已用尽",
            });
          }
          windows.push({
            name: "额度说明",
            used: 0,
            aside: true,
            display: "Default 模型为免费无限；其余免费计量模型按周期配额扣减（上游未提供每日签到接口）",
          });
          if (catalogCount) {
            windows.push({
              name: "可用模型目录",
              used: 0,
              aside: true,
              display: `共 ${catalogCount} 个模型（免费无限 ${unlimitedCount} 个）`,
            });
          }
          if (planText) {
            windows.push({ name: "会员计划", used: 0, aside: true, display: String(planText) });
          }
          return {
            balance: typeof available === "boolean" ? (available ? "周期配额可用" : "周期配额已用尽") : `周期配额已查询${cycleEnd ? `（截止 ${formatTimeSafe(cycleEnd)}）` : ""}`,
            windows,
          };
        } catch (e) {
          return { error: `配额查询异常：${String(e?.message || e).slice(0, 200)}`, signIn: "kept", windows: [] };
        }
      },

      // 说明：经核对开源协议实现，Tabbit 上游没有可靠的每日签到/积分领取接口，
      // 因此按规范不挂载假 checkin，避免向宿主返回误导性领取结果或触发风控。
    },
  };
}

function formatTimeSafe(v) {
  if (!v) return "";
  const d = typeof v === "number" ? new Date(v < 1e12 ? v * 1000 : v) : new Date(v);
  return Number.isFinite(d.getTime()) ? d.toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" }) : String(v);
}

/** 轻量探测 token 在配额接口的状态：401 与明确失效码单独标记，其他状态原样上报。 */
async function probeTokenStatus(origin, cookie) {
  try {
    const r = await httpFetch(`${origin}${QUOTA_PATH}`, { headers: baseHeaders(origin, cookie), timeoutMs: 15_000 });
    const text = await r.text().catch(() => "");
    // 只在非 HTML/WAF 且状态为 401（或 400 JSON 业务拒绝码）时判明确凭证失效；403/429/5xx 一律不算
    const isHtml = /<html|<!doctype html|captcha/i.test(text);
    const explicitAuthInvalid = r.status === 401 && !isHtml && /请先登录|未登录|token.*(expired|invalid)|登录已过期|请先登陆|unauthorized|invalid_token/i.test(text);
    return { ok: r.status === 200, status: r.status, text, explicitAuthInvalid };
  } catch (e) {
    return { ok: false, status: 0, networkError: true, error: String(e?.message || e) };
  }
}

/** 登录时校验：上游配额接口明确 401 才拒绝登录；403/429 等风控限流不误杀有效 JWT。 */
async function verifyTokenOrThrow(parsed) {
  const r = await probeTokenStatus(parsed.origin, parsed.cookie);
  if (r.status === 401 && r.explicitAuthInvalid) {
    throw new Error("Tabbit token 未通过上游登录校验（401 请先登录），请确认 Cookie 完整或重新登录后重试");
  }
  return r;
}

export const _internal = {
  providerId: PROVIDER_ID,
  DEFAULT_SIGN_KEY,
  signHeaders,
  makeProUuid,
  parseCookieInput,
  cookieFromAuth,
  jwtExpiresAtMs,
  jwtClaims,
  messagesToPrompt,
  extractDeltaFromEvent,
  isTerminalEvent,
  decryptChromiumValue,
  getChromiumMasterKey,
  readLocalTabbitCookies,
  openTabbitChat,
  openV1Fallback,
  errorResponseFromUpstream,
  getSignKey,
  signKeyCache,
  setChromeLauncher(fn) { chromeLauncher = fn || ((opts) => launchChromeWindow(opts)); },
  setCdpCookieReader(fn) { cdpCookieReader = fn || cdpDefaultCookieReader; },
  clearCaches() { signKeyCache.clear(); signKeyInflight.clear(); modelCatalogCache.clear(); refreshInflight.clear(); masterKeyCache.clear(); },
};
