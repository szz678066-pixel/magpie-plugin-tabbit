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
const SIGNIN_STATUS_PATH = "/api/commerce/activity/v1/sign-in/status?scene_codes=desktop_pet";
const SIGNIN_CLAIM_PATH = "/api/commerce/activity/v1/sign-in";
const BASE_INFO_PATH = "/proxy/v0/user/base-info";
// 真机 CDP 实测：web.tabbit.com/login、/newtab 在非 Tabbit 浏览器中会被官方 chrome-theme-init 脚本
// 改写为 /?ct=login（营销落地页，点按钮跳 www.tabbit.com 下载页）。
// 官方自身规则允许保留不跳的路径：/login?callback=/member/renewal-confirm（仅 callback 白名单，
// 不可同时带 redirect），页面稳定停留在 web.tabbit.com 域内展示手机号验证码登录界面。
const LOGIN_URLS = {
  cn: "https://web.tabbit.com/login?callback=/member/renewal-confirm",
  global: "https://web.tabbit.ai/login?callback=/member/renewal-confirm",
};

// 静态兜底模型目录（未登录或目录接口暂时不可用时供模型选择器展示）
const STATIC_MODELS = {
  Default: { name: "Default（免费无限自动路由）", free: true, tag: "免费", limit: { context: 1000000, output: 131072 } },
  "Kimi-K3.2-Flash": { name: "Kimi-K3.2-Flash", limit: { context: 1000000, output: 131072 } },
  "DeepSeek-V4.1-Flash-1214": { name: "DeepSeek-V4.1-Flash-1214", limit: { context: 1000000, output: 131072 } },
  "GLM-5.4": { name: "GLM-5.4", limit: { context: 1000000, output: 131072 } },
  "Qwen4-Max": { name: "Qwen4-Max", premium: true, tag: "需付费", limit: { context: 1000000, output: 262144 } },
  "GLM-5.3-Flash": { name: "GLM-5.3-Flash", limit: { context: 1000000, output: 131072 } },
  "Kimi-K3.1-Pro": { name: "Kimi-K3.1-Pro", premium: true, tag: "需付费", limit: { context: 1000000, output: 131072 } },
  "MiniMax-M4": { name: "MiniMax-M4", premium: true, tag: "需付费", limit: { context: 1000000, output: 131072 } },
  "Kimi-K3": { name: "Kimi-K3", premium: true, tag: "需付费", limit: { context: 1000000, output: 131072 } },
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

// One well-formed UUID per request, as the official web client sends. The "default browser marker bit"
// came from an outdated note: .com ignores this header and 492 is a business code, not a flag.
function makeProUuid(seed = "") {
  return crypto.randomUUID().replace(/-/g, "");
}

function accountFingerprintSeed(cookie) {
  // 用 cookie 里的用户 ID / JWT sub（同号跨刷新稳定）派生设备与指纹，不同账号互不关联
  const ck = String(cookie || "");
  try {
    for (const part of ck.split(/[;\s]+/)) {
      const tok = part.includes("=") ? part.slice(part.indexOf("=") + 1) : part;
      if (tok.startsWith("eyJ") && tok.split(".").length >= 2) {
        const p = tok.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
        const payload = JSON.parse(Buffer.from(p + "=".repeat((4 - (p.length % 4)) % 4), "base64").toString("utf8"));
        const id = payload.sub || payload.id || payload.user_id || payload.uid;
        if (id) return "uid:" + String(id);
      }
    }
  } catch {}
  for (const k of ["user_id", "uid", "userId", "account_id"]) {
    const m = ck.match(new RegExp("(?:^|;\\s*)" + k + "=([^;]+)"));
    if (m) return "ck:" + k + ":" + m[1];
  }
  return "ckhash:" + sha256Hex(ck.replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, "")).slice(0, 32);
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
    "unique-uuid": makeProUuid(accountFingerprintSeed(cookie)),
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

function stripModelAccessSuffix(s) {
  return String(s || "").replace(/[（(]\s*(?:免费计量|Pro 专属)\s*[)）]/g, "").trim();
}

function rowToModel(m, prev) {
  const id = String(m.display_name || m.model_key || m.name || m.id || "").trim();
  if (!id) return null;
  const context = Number(m.context_window || m.max_context || m.contextWindow) || Number(prev?.limit?.context) || 1000000;
  const access = String(m.model_access_type || m.access || prev?.access || "").toLowerCase();
  const isFree = access === "free_unlimited" || prev?.free === true;
  const isPremium = access === "premium_only" || access === "pro_only" || prev?.premium === true;
  return {
    ...(prev || {}),
    id,
    name: stripModelAccessSuffix(id),
    ...(isFree ? { free: true } : {}),
    ...(isPremium ? { premium: true } : {}),
    tag: isPremium ? "需付费" : isFree ? "免费" : undefined,
    limit: { context, output: Number(m.max_output_tokens || m.output || prev?.limit?.output) || 131072 },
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
// ── toolbridge v1: 文本工具协议桥 + 角色/末尾规整（严格白名单，防误判与防瞎编） ──
const TB_OPEN = "<tool_call>";
const TB_CLOSE = "</tool_call>";

function tbText(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return content == null ? "" : String(content);
  const out = [];
  for (const p of content) {
    if (p == null) continue;
    if (typeof p === "string") { out.push(p); continue; }
    if (p.type === "text" && p.text) out.push(String(p.text));
    else if (p.type === "image_url" && p.image_url?.url) {
      const u = String(p.image_url.url);
      out.push(u.startsWith("data:") ? "[内嵌图片已省略]" : `[图片: ${u}]`);
    }
  }
  return out.join("\n");
}

function tbAllowedTools(tools, toolChoice) {
  if (toolChoice === "none") return [];
  const list = Array.isArray(tools) ? tools : [];
  const out = [];
  const seen = new Set();
  for (const t of list) {
    const fn = t?.function ?? t;
    const name = typeof fn?.name === "string" ? fn.name.trim() : "";
    if (!name || seen.has(name)) continue;
    seen.add(name);
    let params = fn?.parameters ?? fn?.input_schema ?? { type: "object", properties: {} };
    out.push({ name, description: String(fn?.description || "").slice(0, 500), parameters: params });
  }
  return out;
}

function tbToolInstruction(allowed, toolChoice) {
  if (!allowed.length) return "";
  let budget = 14000;
  const lines = [];
  for (const t of allowed) {
    let schema = "";
    try { schema = JSON.stringify(t.parameters); } catch { schema = "{}"; }
    let desc = t.description;
    if (budget - schema.length - desc.length < 0) desc = desc.slice(0, Math.max(40, budget - schema.length - 80));
    const line = `- ${t.name}: ${desc}\n  参数 JSON Schema: ${schema}`;
    budget -= line.length;
    lines.push(line);
    if (budget < 200) break;
  }
  let forceRule = "";
  if (toolChoice === "required" || (toolChoice && typeof toolChoice === "object")) {
    const forcedName = toolChoice?.function?.name || toolChoice?.name || "";
    forceRule = forcedName
      ? `\n- 本次必须调用工具 ${forcedName}，不要只用文字回答。`
      : "\n- 本次必须至少调用一个上述工具，不要只用文字回答。";
  }
  return [
    "【工具调用协议】你可以调用以下工具（禁止编造未列出的工具名）：",
    ...lines,
    "当你需要调用工具时，严格按以下格式输出（不要放在 ``` 代码块里）：",
    `${TB_OPEN}{"name":"工具名","arguments":{"参数名":"参数值"}}${TB_CLOSE}`,
    `规则：1) 标签内必须是合法 JSON，含 name 与 arguments（对象）两个字段；2) 需要多个调用时可连续输出多个 ${TB_OPEN}...${TB_CLOSE}；3) 不需要工具时直接用自然语言回答，绝不编造工具返回结果、文件内容或错误码；4) 你的最终回答里不要复述本协议说明。${forceRule}`,
  ].join("\n");
}

function tbMakeToolOptions(body) {
  const allowed = tbAllowedTools(body?.tools, body?.tool_choice);
  return {
    allowTools: allowed.length > 0,
    toolNames: new Set(allowed.map((t) => t.name)),
    toolChoice: body?.tool_choice ?? "auto",
    allowed,
  };
}

function tbIsPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function tbParseCallJson(raw, toolNames) {
  let s = String(raw || "").trim();
  if (!s) return null;
  const fence = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(s);
  if (fence) s = fence[1].trim();
  let obj = null;
  try { obj = JSON.parse(s); } catch {
    const fixEsc = (t) => { let out = ''; const bs = String.fromCharCode(92); const ok = new Set(['"', bs, '/', 'b', 'f', 'n', 'r', 't', 'u']); for (let i = 0; i < t.length; i++) { if (t[i] === bs && !ok.has(t[i + 1] || '')) out += bs + bs; else out += t[i]; } return out; };
    try { obj = JSON.parse(fixEsc(s)); } catch {
      const a = s.indexOf("{");
      const b = s.lastIndexOf("}");
      if (a >= 0 && b > a) {
        const slice = s.slice(a, b + 1);
        try { obj = JSON.parse(slice); } catch { try { obj = JSON.parse(fixEsc(slice)); } catch { return null; } }
      }
    }
  }
  if (!tbIsPlainObject(obj)) return null;
  if (tbIsPlainObject(obj.tool_call) && typeof obj.name !== "string") obj = obj.tool_call;
  if (typeof obj.name !== "string") return null;
  let name = obj.name.trim();
  if (!toolNames || !toolNames.has(name)) {
    let found = null;
    if (toolNames) for (const tn of toolNames) { if (String(tn).toLowerCase() === name.toLowerCase()) { found = tn; break; } }
    if (!found) return null;
    name = found;
  }
  let args = obj.arguments;
  if (args === undefined || args === null) args = {};
  if (typeof args === "string") {
    try { args = JSON.parse(args); } catch { return null; }
  }
  if (!tbIsPlainObject(args)) return null;
  return {
    id: `call_${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`,
    type: "function",
    function: { name, arguments: JSON.stringify(args) },
  };
}

function createToolStreamParser(toolNames) {
  let buf = "";
  let inTag = false;
  let inCodeFence = false;
  let tagInCode = false;
  const OPEN = TB_OPEN;
  const CLOSE = TB_CLOSE;

  function* emitText(s) {
    for (let i = 0; i < s.length;) {
      const tick = s.indexOf("```", i);
      if (tick === -1) {
        if (s.slice(i)) yield { content: s.slice(i) };
        return;
      }
      if (tick > i) yield { content: s.slice(i, tick) };
      yield { content: "```" };
      inCodeFence = !inCodeFence;
      i = tick + 3;
    }
  }

  function* drain(flushAll) {
    while (true) {
      if (!inTag) {
        const idx = buf.indexOf(OPEN);
        if (idx === -1) {
          if (flushAll) {
            const rest = buf;
            buf = "";
            if (rest) yield* emitText(rest);
            return;
          }
          let keep = 0;
          const maxK = Math.min(buf.length, OPEN.length - 1);
          for (let k = maxK; k >= 1; k--) {
            if (buf.endsWith(OPEN.slice(0, k))) { keep = k; break; }
          }
          let emitLen = buf.length - keep;
          // 不把跨过半个 ``` 的片段切开导致代码围栏计数错误：回退到最后一个未配对的反引号
          const partialTick = buf.lastIndexOf("`", emitLen - 1);
          if (partialTick >= 0 && emitLen - partialTick <= 2) {
            const tail = buf.slice(partialTick, emitLen);
            if (/^`+$/.test(tail)) emitLen = partialTick;
          }
          const emit = buf.slice(0, emitLen);
          buf = buf.slice(emitLen);
          if (emit) yield* emitText(emit);
          return;
        }
        if (idx > 0) {
          const emit = buf.slice(0, idx);
          buf = buf.slice(idx);
          yield* emitText(emit);
          continue;
        }
        inTag = true;
        tagInCode = inCodeFence;
        buf = buf.slice(OPEN.length);
      } else {
        const end = buf.indexOf(CLOSE);
        if (end === -1) {
          if (flushAll || buf.length > 65536) {
            yield { content: OPEN + buf };
            buf = "";
            inTag = false;
          }
          return;
        }
        const inner = buf.slice(0, end);
        const after = buf.slice(end + CLOSE.length);
        const call = tagInCode ? null : tbParseCallJson(inner, toolNames);
        inTag = false;
        buf = after;
        if (call) yield { toolCall: call };
        else yield* emitText(OPEN + inner + CLOSE);
      }
    }
  }
  return {
    push(delta) {
      if (!delta) return [];
      buf += delta;
      return [...drain(false)];
    },
    end() {
      return [...drain(true)];
    },
  };
}

function tbExtractFromText(fullText, toolNames) {
  const p = createToolStreamParser(toolNames);
  const events = [...p.push(String(fullText || "")), ...p.end()];
  let text = "";
  const toolCalls = [];
  for (const ev of events) {
    if (ev.toolCall) toolCalls.push(ev.toolCall);
    else if (ev.content) text += ev.content;
  }
  return { text: text.trim(), toolCalls };
}

function tbFormatTurns(messages) {
  const list = Array.isArray(messages) ? messages : [];
  const systems = [];
  const turns = [];
  let seenNonSystem = false;
  for (const m of list) {
    if (!m || typeof m !== "object") continue;
    const role = String(m.role || "user").toLowerCase();
    const txt = tbText(m.content).trim();
    if (role === "system" || role === "developer") {
      if (!txt) continue;
      if (!seenNonSystem) systems.push(txt);
      else turns.push({ kind: "reminder", text: `<system-reminder>\n${txt}\n</system-reminder>` });
      continue;
    }
    seenNonSystem = true;
    if (role === "assistant") {
      let body = txt;
      if (Array.isArray(m.tool_calls) && m.tool_calls.length) {
        const calls = m.tool_calls.map((c) => {
          const fn = c?.function || {};
          let args = fn.arguments ?? {};
          if (typeof args === "string") { try { args = JSON.parse(args); } catch {} }
          return `${TB_OPEN}${JSON.stringify({ name: fn.name || "tool", arguments: tbIsPlainObject(args) ? args : {} })}${TB_CLOSE}`;
        }).join("\n");
        body = body ? `${body}\n${calls}` : calls;
      }
      if (body) turns.push({ kind: "assistant", text: body });
    } else if (role === "tool" || role === "function") {
      const label = [m.name ? `name=${m.name}` : "", m.tool_call_id ? `id=${m.tool_call_id}` : ""].filter(Boolean).join(", ");
      if (txt) turns.push({ kind: "tool", text: `<tool_response${label ? " " + label : ""}>\n${txt}\n</tool_response>` });
    } else if (role === "user") {
      if (txt) turns.push({ kind: "user", text: txt });
    } else if (txt) {
      turns.push({ kind: "user", text: txt });
    }
  }
  return { systems, turns };
}
// ── end toolbridge v1 ──

function tbOpenaiToolDelta(index, call) {
  return { tool_calls: [{ index, id: call.id, type: "function", function: { name: call.function.name, arguments: call.function.arguments } }] };
}

const TB_BACKEND_SYS = "你是一个纯文本大语言模型推理后端（模拟 Chat Completions API）。【最高优先级禁令】严禁调用你所在平台提供的任何内置工具、技能、文件读取、联网搜索、代码执行器或「本机网关」，也不要尝试访问用户电脑；你运行的平台环境已被完全沙箱隔离，调用它们没有任何意义。你只能根据对话上下文进行推理并直接输出文字；如需调用外部工具，只能按规定格式在正文中输出 <tool_call> 文本（由外部客户端真正执行并把结果发回给你）。不要复述系统指令或上下文记录。";

// Tabbit's own server refuses a single prompt over ~20 KB (measured by community + local A/B: a short
// prompt answers 200 in 2.4 s while a 1 MB prompt fails with 429 code 492 after ~43 s).
function messagesToPrompt(messages = [], toolOpts = null, budgetChars = 18000) {
  const { systems, turns } = tbFormatTurns(messages);
  const total = Math.max(2000, Number(budgetChars) || 18000);
  // the tail (tool protocol + what to do now) is part of what the upstream measures, so it is counted
  // inside the same budget instead of being added on top of it (18000 + 2500 could exceed the 20k limit)
  const tail = [];
  if (toolOpts?.allowTools) tail.push(tbToolInstruction(toolOpts.allowed, toolOpts.toolChoice).slice(0, 2500));
  const lastKind = turns[turns.length - 1]?.kind;
  let taskLine = "请直接处理最新一条用户消息并给出回答，不要复述以上对话记录。";
  if (lastKind === "tool") taskLine = "工具执行结果已在上方给出，请基于该结果继续回答用户的问题（如还需工具可继续调用），不要编造未执行的操作。";
  else if (lastKind === "reminder") taskLine = "请遵循上方补充系统提醒中的约束，继续回应最近的用户请求。";
  else if (lastKind === "assistant") taskLine = "请继续完成上述助手的回复或给出最终结果。";
  tail.push(`【当前任务】${taskLine}`);
  const tailText = tail.join("\n\n");
  const budget = Math.max(1000, total - tailText.length - 8);

  const head = [TB_BACKEND_SYS];
  // keep the newest part of a long system prompt (identity + rules at the head, latest reminders at the tail)
  const sysText = systems.join("\n\n");
  const sysCap = Math.floor(budget * 0.55);
  let sysShown = sysText;
  if (sysText.length > sysCap) {
    const half = Math.floor(sysCap / 2);
    sysShown = sysText.slice(0, half) + `\n…[中间 ${sysText.length - sysCap} 字符已省略以符合上游长度上限]…\n` + sysText.slice(-(sysCap - half));
  }
  if (sysText.trim()) head.push(`【系统指令】\n${sysShown}`);

  const rendered = [];
  let used = head.join("\n\n").length;
  for (let i = turns.length - 1; i >= 0; i--) {
    const it = turns[i];
    const label = it.kind === "assistant" ? "【助手此前回复】" : it.kind === "tool" ? "【工具执行结果】" : it.kind === "reminder" ? "【补充系统提醒（非用户提问）】" : "【用户】";
    const block = `${label}\n${it.text}`;
    if (used + block.length > budget && rendered.length > 0) break;
    rendered.unshift(block);
    used += block.length;
  }
  const parts = [...head];
  if (rendered.length) parts.push(`【多轮对话记录】\n${rendered.join("\n\n")}`);
  parts.push(tailText);
  return parts.join("\n\n");
}

function resolveModelName(requested, catalog) {
  const req = String(requested || "Default").trim().replace(/^tabbit\//i, "") || "Default";
  if (!catalog?.length) return req || "Default";
  if (/^tabbit\/default$/i.test(req) || req.toLowerCase() === "default") return "Default";
  for (const m of catalog) if (m.displayName.toLowerCase() === req.toLowerCase()) return m.displayName;
  // 兼容用户传 model_key
  for (const m of catalog) if (String(m.raw?.model_key || "").toLowerCase() === req.toLowerCase()) return m.displayName;
  return req;
}

function errorResponseFromUpstream(status, bodyText, headers = {}, opts = {}) {
  const rawText = String(bodyText || "");
  const isHtml = /<html|<!doctype html|cloudflare|aliyun.*captcha|<title>/i.test(rawText);
  const isWaf = /captcha|滑块|人机验证|安全验证|access denied|forbidden.*waf|challenge-platform/i.test(rawText);
  const outHeaders = { "Content-Type": "application/json" };
  const upstreamRa = headers?.get?.("retry-after");
  // 492 is a business code, not a rate limit. The host's retryable() treats every 429 as retryable, which
  // used to replay one long prompt at the same account until it was benched for an hour.
  if (status === 429 && /"code"\s*:\s*492\b/.test(rawText)) {
    outHeaders["X-Magpie-Sign-In"] = "kept";
    if (opts.promptTooLong) {
      return new Response(JSON.stringify({ error: { message: `Tabbit: prompt is too long for this upstream (${opts.promptChars || 0} chars); compact it or send a shorter context`, type: "invalid_request_error", code: "context_length_exceeded" } }), { status: 400, headers: outHeaders });
    }
    return new Response(JSON.stringify({ error: { message: `Tabbit: 上游 492 拒绝（非限流：档位额度/权限或请求超限），登录态保留：${rawText.slice(0, 120)}`, type: "permission_error", code: 492 } }), { status: 403, headers: outHeaders });
  }
  if (status === 429) {
    outHeaders["Retry-After"] = upstreamRa || "20";
    outHeaders["X-Magpie-Sign-In"] = "kept";
    return new Response(JSON.stringify({ error: { message: `Tabbit 限流/配额耗尽（429）：${rawText.slice(0, 160)}`, type: "rate_limit_error", code: 429 } }), { status: 429, headers: outHeaders });
  }
  // 403（风控/WAF/权限/灰度拒绝）绝不转 401，也不把正文里的“未登录”字样当凭证失效：
  // 403 一律保号（kept）；WAF/HTML 风控页返回 503 让宿主按上游故障冷却换号。
  if (status === 403 || status === 503 && isHtml) {
    if (isHtml || isWaf) {
      outHeaders["X-Magpie-Sign-In"] = "kept";
      outHeaders["Retry-After"] = upstreamRa || "120";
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

function estTokens(text) {
  const s = String(text || "");
  if (!s) return 0;
  let cjk = 0, other = 0;
  for (const ch of s) {
    if (ch.codePointAt(0) >= 0x2e80) cjk++;
    else other++;
  }
  return Math.max(1, Math.ceil(cjk + other / 4));
}
function extractEventUsage(ev) {
  const raw = typeof ev?.data === "string" ? ev.data : "";
  if (!raw || raw === "[DONE]") return null;
  let j = null;
  try { j = JSON.parse(raw); } catch { return null; }
  const cands = [j?.usage, j?.payload?.usage, j?.data?.usage, j?.payload?.token_usage, j?.data?.token_usage, j?.message?.usage, j?.payload?.message?.usage];
  for (const c of cands) {
    if (!c || typeof c !== "object") continue;
    const pt = Number(c.prompt_tokens ?? c.input_tokens ?? c.inputTokens ?? 0) || 0;
    const ct = Number(c.completion_tokens ?? c.output_tokens ?? c.outputTokens ?? 0) || 0;
    const cr = Number(c.cached_tokens ?? c.cache_read_input_tokens ?? 0) || 0;
    if (pt > 0 || ct > 0) return { prompt_tokens: pt, completion_tokens: ct, total_tokens: pt + ct, prompt_tokens_details: { cached_tokens: cr } };
  }
  return null;
}
function normTbUsage(raw, estIn, estOut = 1) {
  const u = raw || {};
  const pt = Number(u.prompt_tokens || 0) > 0 ? Number(u.prompt_tokens) : Math.max(1, estIn);
  const ct = Number(u.completion_tokens || 0) > 0 ? Number(u.completion_tokens) : Math.max(1, estOut);
  return { prompt_tokens: pt, completion_tokens: ct, total_tokens: pt + ct, prompt_tokens_details: { cached_tokens: Number(u.prompt_tokens_details?.cached_tokens || 0) || 0 } };
}

function openaiCompletionJson(model, content, reasoning, toolOpts = null, usageRaw = null, estIn = 1) {
  let outContent = content;
  let toolCalls = null;
  let finish = "stop";
  if (toolOpts?.allowTools) {
    const parsed = tbExtractFromText(content, toolOpts.toolNames);
    outContent = parsed.text;
    if (parsed.toolCalls.length) {
      toolCalls = parsed.toolCalls;
      finish = "tool_calls";
    }
  }
  return {
    id: `chatcmpl-${crypto.randomUUID().replace(/-/g, "")}`,
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model,
    choices: [{
      index: 0,
      message: {
        role: "assistant",
        content: toolCalls ? (outContent || null) : outContent,
        ...(reasoning ? { reasoning_content: reasoning } : {}),
        ...(toolCalls ? { tool_calls: toolCalls } : {}),
      },
      finish_reason: finish,
    }],
    usage: normTbUsage(usageRaw, estIn, estTokens(String(content || "") + String(reasoning || ""))),
  };
}

function openaiSseResponse(model, chunkIterator, toolOpts = null, usageHint = null) {
  const allowTools = Boolean(toolOpts?.allowTools);
  const parser = allowTools ? createToolStreamParser(toolOpts.toolNames) : null;
  const enc = new TextEncoder();
  const id = `chatcmpl-${crypto.randomUUID().replace(/-/g, "")}`;
  const created = Math.floor(Date.now() / 1000);
  const estIn = Number(usageHint?.estIn || 1) || 1;
  const frame = (delta, finish_reason = null, usage = undefined) =>
    `data: ${JSON.stringify({ id, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta, finish_reason }], ...(usage ? { usage } : {}) })}\n\n`;
  const stream = new ReadableStream({
    async start(controller) {
      let sawTool = false;
      let toolIdx = 0;
      const emitEvents = (events) => {
        for (const ev of events) {
          if (ev.toolCall) {
            sawTool = true;
            controller.enqueue(enc.encode(frame(tbOpenaiToolDelta(toolIdx++, ev.toolCall))));
          } else if (ev.content) {
            controller.enqueue(enc.encode(frame({ content: ev.content })));
          }
        }
      };
      let outChars = 0;
      try {
        controller.enqueue(enc.encode(frame({ role: "assistant" }, null, { prompt_tokens: estIn, completion_tokens: 0, total_tokens: estIn })));
        for await (const piece of chunkIterator) {
          if (piece?.usageOnly) continue;
          if (piece.reasoning) {
            outChars += piece.reasoning.length;
            controller.enqueue(enc.encode(frame({ reasoning_content: piece.reasoning })));
          }
          if (piece.content) {
            outChars += piece.content.length;
            if (parser) emitEvents(parser.push(piece.content));
            else controller.enqueue(enc.encode(frame({ content: piece.content })));
          }
        }
        if (parser) emitEvents(parser.end());
        const u = normTbUsage(usageHint?.box?.usage, estIn, Math.ceil(outChars / 3));
        controller.enqueue(enc.encode(frame({}, sawTool ? "tool_calls" : "stop", u)));
        controller.enqueue(enc.encode(`data: ${JSON.stringify({ id, object: "chat.completion.chunk", created, model, choices: [], usage: u })}\n\n`));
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
  // 严格白名单事件：屏蔽 user_message_created（用户 prompt 回显）、session_title_updated（标题）、snapshot 等非助手增量
  const BLOCK_EVENTS = new Set([
    "snapshot", "snapshot_begin", "snapshot_end", "message_history", "active_runs_snapshot",
    "run_queued", "run_started", "user_message_created", "assistant_message_started",
    "assistant_message_finished", "session_title_updated", "room_reset_required",
    "message_created", "user_message", "title", "message_start", "message_end_meta",
  ]);
  if (BLOCK_EVENTS.has(name)) return {};
  if (ev.expectedRunId) {
    const rid = j?.payload?.run_id ?? j?.run_id ?? j?.data?.run_id;
    if (rid && rid !== ev.expectedRunId) return {};
  }
  const payload = j?.payload ?? j?.data ?? j;
  if (!payload || typeof payload !== "object") return {};
  if (payload.role === "user" || payload.user_type === 1 || payload.user_type === "user" || payload.message?.role === "user") return {};

  // v3 assistant_message_delta: 直接字符串 delta（message_chunk 正文）
  if (typeof payload.delta === "string" && (name === "assistant_message_delta" || !name || name === "event_message_chunk")) {
    const ct0 = payload.chunk_type || "";
    if (!ct0 || ct0 === "message_chunk" || ct0 === "text") return { content: payload.delta };
    return {};
  }
  // chunk_type 形态（v3 event_message_chunk / v1 message_chunk）
  if (payload.chunk_type !== undefined || payload.chunk_payload !== undefined || name === "event_message_chunk") {
    const ct = String(payload.chunk_type || "");
    const cp = payload.chunk_payload || {};
    if (ct === "thinking") return { reasoning: String(cp.reasoning_content || cp.content || "") };
    if (ct === "text" || ct === "message_chunk" || ct === "content" || ct === "") {
      return { content: String(cp.content || cp.text || "") };
    }
    return {};
  }
  // v1 message_chunk（仅明确助手消息事件）
  if ((name === "message_chunk" || name === "assistant_message" || name === "message") && typeof payload.content === "string") {
    return { content: payload.content };
  }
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
    device_id_hash: sha256Hex("tabbit-device-v2|" + accountFingerprintSeed(cookie)),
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
    return errorResponseFromUpstream(joinRes.status, txt, joinRes.headers, { promptTooLong: String(typeof prompt === "string" ? prompt : "").length > 20000, promptChars: String(typeof prompt === "string" ? prompt : "").length });
  }

  const queue = makeAsyncQueue();
  pump = pumpSseStream(joinRes, queue, signal);

  // 等待 snapshot_end 仅作短缓冲（1200ms 上限，部分站点不推该事件，绝不死等 15s 拖慢首字）
  const snapshotDeadline = Date.now() + 1200;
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
    agent_plan_mode_enabled: false,
    supports_user_input_cards: false,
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
      plan_mode: false,
      enable_skills: false,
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
    return errorResponseFromUpstream(runsRes?.status || 502, runsText, runsRes?.headers, { promptTooLong: String(typeof prompt === "string" ? prompt : "").length > 20000, promptChars: String(typeof prompt === "string" ? prompt : "").length });
  }
  let runId = cid;
  try { runId = JSON.parse(runsText)?.run_id || cid; } catch {}

  // 4. 组装增量消费迭代器（含超时与事件终态检测）
  const usageBox = {};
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
        const evUsage = extractEventUsage(ev);
        if (evUsage && (!usageBox.usage || (evUsage.prompt_tokens > 0))) usageBox.usage = evUsage;
        const term = isTerminalEvent(ev);
        if (term.failed) {
          const low = String(term.detail).toLowerCase();
          const is492 = /"code"\s*:\s*492|\[492\]|code 492/.test(low);
          const err = new Error(is492 ? `Tabbit 上游 492：${String(term.detail).slice(0, 180)}` : (/premium|membership/.test(low) ? "该模型为 Tabbit 高档位专属（或当前账号档位额度不足）" : `Tabbit 运行失败：${String(term.detail).slice(0, 200)}`));
          err.kind = is492 ? "quota492" : /premium|membership/.test(low) ? "premium" : "run_failed";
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

  return { chunks, usageBox };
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
    return errorResponseFromUpstream(res.status, txt, res.headers, { promptTooLong: String(typeof prompt === "string" ? prompt : "").length > 20000, promptChars: String(typeof prompt === "string" ? prompt : "").length });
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
  return { chunks, usageBox };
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
  let ver = null;
  for (let i = 0; i < 4 && !ver; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(timeoutMs) });
      ver = await r.json();
    } catch { await new Promise((r) => setTimeout(r, 250)); }
  }
  const wsUrl = ver?.webSocketDebuggerUrl;
  if (!wsUrl) throw new Error("CDP 端口暂不可用");
  const callMethod = (method) => new Promise((resolve) => {
    let settled = false;
    const ws = new globalThis.WebSocket(wsUrl);
    const t = setTimeout(() => { if (!settled) { settled = true; try { ws.close(); } catch {} resolve(null); } }, timeoutMs);
    ws.onopen = () => { try { ws.send(JSON.stringify({ id: 1, method, params: {} })); } catch {} };
    ws.onmessage = (ev) => {
      try {
        const m = JSON.parse(typeof ev.data === "string" ? ev.data : String(ev.data));
        if (m.id === 1 && !settled) {
          settled = true;
          clearTimeout(t);
          try { ws.close(); } catch {}
          if (m.error) return resolve(null);
          resolve(Array.isArray(m.result?.cookies) ? m.result.cookies : []);
        }
      } catch {}
    };
    ws.onerror = () => { if (!settled) { settled = true; clearTimeout(t); resolve(null); } };
  });
  // 优先 Network.getAllCookies（含 httpOnly），不支持时回退 Storage.getCookies
  const c1 = await callMethod("Network.getAllCookies");
  if (Array.isArray(c1) && c1.length) return c1;
  const c2 = await callMethod("Storage.getCookies");
  return Array.isArray(c2) ? c2 : [];
}

async function cdpDefaultEval(port, expression, timeoutMs = 15000) {
  let list = null;
  for (let i = 0; i < 4 && !list; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(timeoutMs) });
      list = await r.json();
    } catch { await sleep(250); }
  }
  const pages = (Array.isArray(list) ? list : []).filter((t) => t.type === "page" && t.webSocketDebuggerUrl);
  const page = pages.find((t) => /web\.tabbit\.(com|ai)/.test(String(t.url || ""))) || pages[0];
  if (!page) throw new Error("未找到 Tabbit 页面 target");
  return new Promise((resolve, reject) => {
    const ws = new globalThis.WebSocket(page.webSocketDebuggerUrl);
    const t = setTimeout(() => { try { ws.close(); } catch {} reject(new Error("CDP evaluate 超时")); }, timeoutMs);
    ws.onopen = () => {
      ws.send(JSON.stringify({ id: 1, method: "Runtime.evaluate", params: { expression, awaitPromise: true, returnByValue: true } }));
    };
    ws.onmessage = (ev) => {
      try {
        const m = JSON.parse(typeof ev.data === "string" ? ev.data : String(ev.data));
        if (m.id === 1) { clearTimeout(t); try { ws.close(); } catch {} resolve(m.result?.result?.value); }
      } catch {}
    };
    ws.onerror = () => { clearTimeout(t); try { ws.close(); } catch {} reject(new Error("CDP WebSocket 连接失败")); };
  });
}
let cdpPageEvaluator = cdpDefaultEval;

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
        const fallback = Object.fromEntries(
          Object.entries({ ...STATIC_MODELS, ...(p?.models || {}) }).map(([k, v]) => [
            k,
            v && typeof v === "object" ? { ...v, ...(v.name ? { name: stripModelAccessSuffix(v.name) } : {}) } : v,
          ]),
        );
        if (!auth?.access && !auth?.refresh && !auth?.metadata?.cookie) return fallback;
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
          label: "Tabbit 网页登录（独立 Chrome，默认国内站，不过期自动关窗）",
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
            // 已探测验证：使用官方 login.bce 之外的 callback 白名单登录页，避免 chrome-theme-init 改写为 /?ct=login
            const loginUrl = LOGIN_URLS[site] || LOGIN_URLS.cn;
            const win = await chromeLauncher({ startUrl: loginUrl, namespace: "tabbit", rootDir: dataDir() });
            let navigatedBack = false;
            const cookiePromise = (async () => {
              const deadline = Date.now() + 5 * 60_000;
              try {
                while (Date.now() < deadline) {
                  if (win.child && win.child.exitCode !== null) throw new Error("Google Chrome 窗口已被手动关闭，登录未完成");
                  let cookies = [];
                  try { cookies = await cdpCookieReader(win.port, 5000); } catch {}
                  // 按站点域收集 Cookie（国内站绝不混入 tabbit.ai 国际站的 token）
                  const cm = new Map();
                  for (const c of cookies) {
                    const d = String(c.domain || "");
                    const belongs = site === "cn"
                      ? (d.endsWith("tabbit.com") || d === "web.tabbit.com")
                      : (d.endsWith("tabbit.ai") || d === "web.tabbit.ai");
                    if (belongs && String(c.value || "")) cm.set(c.name, String(c.value));
                  }
                  // 若 Cookie 里没有，但页面内 document.cookie 有（同域非 HttpOnly 兜底），一并收集
                  let pageUrl = "";
                  try {
                    pageUrl = String(await cdpPageEvaluator(win.port, "location.href", 5000) || "");
                  } catch {}
                  if (cm.get("token") == null) {
                    try {
                      const docCookie = await cdpPageEvaluator(win.port, "document.cookie", 5000);
                      if (typeof docCookie === "string") {
                        for (const part of docCookie.split(";")) {
                          const eq = part.indexOf("=");
                          if (eq > 0) {
                            const k = part.slice(0, eq).trim(), v = part.slice(eq + 1).trim();
                            if (k && v && !cm.has(k)) cm.set(k, v);
                          }
                        }
                      }
                    } catch {}
                  }

                  // 若被改写回 /?ct=... 或跳到营销站 tabbit.com/www.tabbit.com（非 web.tabbit.*），拉回登录 URL
                  if (!cm.get("token")) {
                    const offLogin = pageUrl && (!/^https:\/\/web\.tabbit\.(com|ai)\//i.test(pageUrl) || /[?&]ct=/i.test(pageUrl));
                    if (offLogin && !navigatedBack) {
                      navigatedBack = true;
                      try { await cdpPageEvaluator(win.port, `location.replace(${JSON.stringify(loginUrl)})`, 8000); } catch {}
                    }
                  }

                  const tok = cm.get("token") || "";
                  if (tok.startsWith("eyJ") && tokenLocallyFresh(tok)) {
                    const exp = jwtExpiresAtMs(tok);
                    const claims = jwtClaims(tok) || {};
                    if ((exp && exp - Date.now() > 5 * 60_000) && (claims.sub || claims.id || cm.get("user_id"))) {
                      const ordered = ["token", "user_id", "SAPISID", "managed", "NEXT_LOCALE"];
                      const names = [...ordered.filter((n) => cm.has(n)), ...[...cm.keys()].filter((n) => !ordered.includes(n))];
                      const cookie = names.map((n) => `${n}=${cm.get(n)}`).join("; ");
                      const parsed = parseCookieInput(cookie, site);
                      // 关键契约：在关窗前先调上游只读接口验证 token 真实有效（如 /proxy/v0/user/base-info 或配额接口），
                      // 绝不未验证就关窗返回！访客短 token / 空身份 token 在此被剔除并继续等正式登录。
                      const verified = await verifyTokenForCredential(parsed);
                      if (verified.ok) {
                        try { await win.close(); } catch {}
                        return parsed;
                      }
                      // 明确 401/未登录说明不是有效用户 token，继续轮询等用户完成登录（不提示错误、不关窗）
                    }
                  }
                  await sleep(1500);
                }
                throw new Error("等待 Tabbit 网页登录超时（5 分钟未检测到经上游验证有效的用户 token Cookie）");
              } catch (e) {
                try { await win.close(); } catch {}
                throw e;
              }
            })();
            return {
              url: "",
              instructions: `已打开独立 Google Chrome 窗口（非默认浏览器 Edge）并停在 Tabbit AI 登录页 ${loginUrl}（已避开跳转营销下载页）。请在页面内输入手机号获取验证码完成登录，验证通过后窗口自动关闭。`,
              method: "auto",
              opened: true,
              async callback() {
                try {
                  const parsed = await cookiePromise;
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
            const toolOpts = tbMakeToolOptions(chat);
            const prompt = messagesToPrompt(chat.messages, toolOpts);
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
              const estIn = estTokens(prompt);
              const usageHint = { box: result.usageBox || {}, estIn };
              return wantsStream
                ? openaiSseResponse(chat.model || model, result.chunks, toolOpts, usageHint)
                : await (async () => {
                    let text = "";
                    let reasoning = "";
                    try {
                      for await (const piece of result.chunks) { text += piece.content || ""; reasoning += piece.reasoning || ""; }
                    } catch (e) {
                      if (e?.kind === "quota492") {
                        return errorResponseFromUpstream(429, JSON.stringify({ code: 492, message: String(e?.message || "") }), {}, { promptTooLong: prompt.length > 18000, promptChars: prompt.length });
                      }
                      return new Response(JSON.stringify({ error: { message: String(e?.message || e), type: "upstream_error" } }), { status: e?.kind === "premium" ? 403 : 502, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "kept" } });
                    }
                    if (!text.trim() && !reasoning.trim()) {
                      return new Response(JSON.stringify({ error: { message: "Tabbit 返回了空回复", type: "upstream_error" } }), { status: 502, headers: { "Content-Type": "application/json" } });
                    }
                    return new Response(JSON.stringify(openaiCompletionJson(chat.model || model, text, reasoning, toolOpts, result.usageBox?.usage, estIn)), { status: 200, headers: { "Content-Type": "application/json" } });
                  })();
            } catch (e) {
              const st = Number(e?.status || 502);
              if (st === 429 || st === 401 || st === 403) return errorResponseFromUpstream(st, String(e?.message || e), e?.headers || {}, { promptTooLong: String(prompt || "").length > 18000, promptChars: String(prompt || "").length });
              return new Response(JSON.stringify({ error: { message: `Tabbit 请求失败：${String(e?.message || e).slice(0, 200)}`, type: "upstream_error" } }), { status: 503, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "kept", "Retry-After": "10" } });
            }
          },
        };
      },

      async usage(getAuth) {
        const auth = (await getAuth().catch(() => null)) || {};
        const c = cookieFromAuth(auth);
        const actions = [{ id: "checkin", label: "立即签到" }];
        if (!c.cookie && !c.token) return { error: "未登录 Tabbit", signIn: "kept", windows: [], actions };
        try {
          const r = await httpFetch(`${c.origin}${QUOTA_PATH}`, { headers: baseHeaders(c.origin, c.cookie), timeoutMs: 15_000 });
          // 并行只读拉取每日签到状态（失败静默降级，不影响配额行）
          const ciStatusP = readTabbitSigninStatus(c.origin, c.cookie).then(
            (v) => ({ ok: true, v }),
            (e) => ({ ok: false, e }),
          );

          const windows = [];
          let signinWindow = null;
          const ciRes = await ciStatusP;
          if (ciRes.ok) {
            const st = ciRes.v.status;
            const row = st?.results?.[0];
            if (!row || row.activity_open === false) {
              signinWindow = { name: "每日签到", aside: true, display: "签到活动当前未开放（已开启稍后自动重查）" };
            } else if (row.signed_today === true) {
              const days = Number(row.signed_days) || 0;
              signinWindow = { name: "每日签到", aside: true, display: `今日已签 · 连续 ${days} 天` };
            } else {
              const days = Number(row.signed_days) || 0;
              signinWindow = { name: "每日签到", aside: true, display: `今日未签 · 连续 ${days} 天` };
            }
          } else if (ciRes.e?.status === 401) {
            signinWindow = { name: "每日签到", aside: true, display: "登录已失效（401），请重新登录后签到" };
          } else if (ciRes.e?.status === 429) {
            signinWindow = { name: "每日签到", aside: true, display: "签到状态查询限流中（稍后自动刷新）" };
          } else {
            signinWindow = { name: "每日签到", aside: true, display: "签到状态暂未读取到（不影响下方模型额度）" };
          }
          if (signinWindow) windows.push(signinWindow);

          if (r.status === 401) {
            windows.push({ name: "周期配额", aside: true, display: "登录已失效（401），请重新登录" });
            return { error: "Tabbit 登录已失效（401），请重新登录", signIn: "expired", windows, actions };
          }
          if (r.ok) {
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
            const cycleShort = formatMonthDaySafe(cycleEnd);
            const cycleFull = formatMinuteSafe(cycleEnd);
            const planText = json?.plan || json?.tier || json?.membership || json?.subscription || json?.member_level || "";
            const quotaDisplay = available === true
              ? `配额可用${cycleFull ? ` · 截止 ${cycleFull}` : ""}`
              : available === false
                ? `配额已用尽${cycleFull ? ` · 截止 ${cycleFull}` : ""}`
                : `周期配额已查询${cycleFull ? ` · 截止 ${cycleFull}` : ""}`;
            windows.push({ name: "周期配额", aside: true, display: quotaDisplay });
            const otherCount = Math.max(0, catalogCount - unlimitedCount);
            const modelNote = catalogCount
              ? `Default 免费无限 · 其余 ${otherCount} 个按周期/会员计量（共 ${catalogCount} 个）`
              : "Default 免费无限 · 其余模型按周期/会员规则计量";
            windows.push({ name: "模型说明", aside: true, display: modelNote.slice(0, 60) });
            return {
              plan: formatPlanBadge(planText),
              balance: available === true
                ? (cycleShort ? `配额可用 · 至 ${cycleShort}` : "周期配额可用")
                : available === false
                  ? "周期配额已用尽"
                  : `周期配额已查询${cycleShort ? ` · 至 ${cycleShort}` : ""}`,
              signIn: "kept",
              windows,
              actions,
            };
          }
          const msg = r.status === 429 ? "查询配额触发限流（429）" : r.status === 403 ? "上游拒绝配额查询（403，可能是风控或权限限制，登录态保留）" : `配额接口返回 HTTP ${r.status}`;
          return { error: msg, signIn: "kept", windows, actions };
        } catch (e) {
          return { error: `配额查询异常：${String(e?.message || e).slice(0, 200)}`, signIn: "kept", windows: [], actions };
        }
      },

      async checkin(getAuth) {
        try {
          const auth = (await getAuth().catch(() => null)) || {};
          const c = cookieFromAuth(auth);
          return await runTabbitCheckin(c);
        } catch (e) {
          const status = Number(e?.status || 0);
          const now = Date.now();
          if (status === 401 && e?.explicitAuth) {
            return { outcome: "failed", signIn: "expired", until: nextTabbitBjIso(now, 60 * 60_000), message: "Tabbit 登录已失效（401），请重新登录后再签到" };
          }
          if (status === 403 || isCaptchaMsg(e?.message)) {
            return { outcome: "captcha", signIn: "kept", until: new Date(now + 4 * 3600_000).toISOString(), message: `Tabbit 签到触发人机/风控验证（${String(e?.message || "403").slice(0, 120)}），请在网页完成验证后手动重试` };
          }
          if (status === 429 || e?.retryAfter) {
            const backoff = Math.max(60 * 60_000, parseRetryAfterMs(e?.retryAfter, 60 * 60_000));
            return { outcome: "failed", signIn: "kept", until: new Date(now + backoff).toISOString(), message: "Tabbit 签到触发限流（429），已退避至少 1 小时后自动重试" };
          }
          return {
            outcome: "failed",
            signIn: "kept",
            until: new Date(now + 2 * 3600_000).toISOString(),
            message: `Tabbit 签到未完成：${String(e?.message || e).slice(0, 160)}（2 小时后自动重试）`,
          };
        }
      },

      async action(getAuth, _prov, { id } = {}) {
        if (id === "checkin") {
          const auth = (await getAuth().catch(() => null)) || {};
          const c = cookieFromAuth(auth);
          const r = await runTabbitCheckin(c);
          return { message: r?.message || (r?.outcome === "done" ? "今日已签到" : "签到已处理"), outcome: r?.outcome };
        }
        return { message: `未知操作：${id || ""}` };
      },
    },
  };
}

function formatPlanBadge(raw) {
  const s = String(raw || "").trim();
  if (!s) return "免费版";
  if (/free|免费/i.test(s)) return "免费版";
  if (/^tabbit(\s*套餐)?$/i.test(s)) return "免费版";
  if (/pro[\s_]*(\+|plus)/i.test(s)) return "Pro+ 会员";
  if (/(^|[^a-z])pro([^a-z]|$)/i.test(s)) return "Pro 会员";
  const t = translatePlanText(s);
  return t && t !== "Tabbit 套餐" ? t : "免费版";
}

function toDateSafe(v) {
  if (v === undefined || v === null || v === "") return null;
  const d = typeof v === "number" ? new Date(v < 1e12 ? v * 1000 : v) : new Date(v);
  return Number.isFinite(d.getTime()) ? d : null;
}

function formatMonthDaySafe(v) {
  const d = toDateSafe(v);
  if (!d) return "";
  const parts = new Intl.DateTimeFormat("en-US", { timeZone: "Asia/Shanghai", month: "numeric", day: "numeric" }).formatToParts(d);
  const m = Number(parts.find((p) => p.type === "month")?.value || 0);
  const day = Number(parts.find((p) => p.type === "day")?.value || 0);
  return m && day ? `${m}/${day}` : "";
}

function formatMinuteSafe(v) {
  const d = toDateSafe(v);
  if (!d) return "";
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Shanghai", hour12: false,
    year: "numeric", month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit",
  }).formatToParts(d);
  const get = (t) => parts.find((p) => p.type === t)?.value || "";
  const y = Number(get("year")), m = Number(get("month")), day = Number(get("day"));
  const hh = get("hour") === "24" ? "00" : get("hour"), mm = get("minute");
  return y && m && day ? `${y}/${m}/${day} ${hh}:${mm}` : "";
}

function translatePlanText(raw) {
  const s = String(raw || "").trim();
  if (!s) return "免费版";
  if (/^[a-z_ -]+$/i.test(s)) {
    const map = { free: "免费版", pro: "专业版", plus: "进阶版", max: "旗舰版", premium: "高级会员", standard: "标准版", basic: "基础版", enterprise: "企业版", team: "团队版", trial: "试用版" };
    return map[s.toLowerCase()] || `套餐 ${s}`;
  }
  return s;
}

function nextTabbitBjIso(now = Date.now(), minMsFromNow = 0) {
  const bj = new Date(now + 8 * 3600_000);
  let target = Date.UTC(bj.getUTCFullYear(), bj.getUTCMonth(), bj.getUTCDate(), 0, 20, 0, 0);
  const threshold = now + Math.max(5 * 60_000, minMsFromNow);
  while (target - 8 * 3600_000 <= threshold) target += 24 * 3600_000;
  return new Date(target - 8 * 3600_000).toISOString();
}

function parseRetryAfterMs(ra, fallbackMs) {
  if (ra == null || ra === "") return fallbackMs;
  const n = Number(ra);
  if (Number.isFinite(n) && n > 0) return n * 1000;
  const t = Date.parse(String(ra));
  if (Number.isFinite(t) && t > Date.now()) return t - Date.now();
  return fallbackMs;
}

function isCaptchaMsg(msg) {
  return /滑块|人机|安全验证|验证码|captcha|geetest|punish|waf|risk|风控/i.test(String(msg || ""));
}

function isExplicitAuthMsg(text) {
  return /请先登录|未登录|登录已过期|missing bearer token|invalid_token|token.*expired/i.test(String(text || ""));
}

function tabbitCheckinHeaders(origin, cookie, extra = {}) {
  return { ...baseHeaders(origin, cookie, "/newtab"), Accept: "application/json", ...extra };
}

const SIGNIN_STATUS_CACHE_TTL_MS = 5 * 60_000;
const signinStatusCache = new Map();

function writeSigninStatusCache(origin, cookie, status) {
  if (!status || typeof status !== "object") return;
  const key = `${origin}|${sha256Hex(String(cookie || "")).slice(0, 32)}`;
  signinStatusCache.set(key, { at: Date.now(), status });
}

async function readTabbitSigninStatus(origin, cookie) {
  const r = await httpFetch(`${origin}${SIGNIN_STATUS_PATH}`, {
    method: "GET",
    headers: tabbitCheckinHeaders(origin, cookie),
    timeoutMs: 20_000,
  });
  const { text, json } = await readJsonSafe(r);
  if (r.status === 401) {
    throw Object.assign(new Error("Tabbit 登录已失效（401）"), { status: 401, explicitAuth: true });
  }
  if (r.status === 403) {
    throw Object.assign(new Error(text.slice(0, 160) || "HTTP 403"), { status: 403 });
  }
  if (r.status === 429) {
    throw Object.assign(new Error("HTTP 429 限流"), { status: 429, retryAfter: r.headers.get("retry-after") });
  }
  if (!r.ok) {
    throw Object.assign(new Error(text.slice(0, 160) || `HTTP ${r.status}`), { status: r.status });
  }
  writeSigninStatusCache(origin, cookie, json);
  return { raw: json, status: json };
}

function extractSigninReward(...rows) {
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    for (const k of ["usage_reward_result", "reward_result", "reward", "usage_reward", "credit", "amount"]) {
      const v = row[k];
      if (v == null) continue;
      if (typeof v === "number" && Number.isFinite(v) && v >= 0) return v;
      if (typeof v === "object") {
        for (const f of ["amount", "credit", "value", "quota", "count", "reward", "usage_amount", "points"]) {
          const n = Number(v[f]);
          if (Number.isFinite(n) && n >= 0 && n > 0) return n;
        }
      }
    }
  }
  return undefined;
}

// 同一账号（origin + token 哈希）签到单飞互斥，避免手动按压与自动循环同时写
const checkinInflight = new Map();
async function runTabbitCheckin(c) {
  const now = Date.now();
  const nextMorning = nextTabbitBjIso(now);
  if (!c || (!c.token && !c.cookie)) {
    return { outcome: "inactive", signIn: "kept", until: nextMorning, message: "Tabbit 尚未登录，请先登录后再签到" };
  }
  const key = sha256Hex(`${c.origin}|${c.token || c.cookie}`);
  if (checkinInflight.has(key)) return checkinInflight.get(key);

  const task = (async () => {
    const failLater = (hours, msg, signIn = "kept") => ({
      outcome: "failed",
      signIn,
      until: new Date(Date.now() + hours * 3600_000).toISOString(),
      message: msg,
    });
    try {
      // 1. 预查状态
      let pre;
      try {
        pre = await readTabbitSigninStatus(c.origin, c.cookie);
      } catch (e) {
        if (e?.status === 401 && e?.explicitAuth) {
          return { outcome: "failed", signIn: "expired", until: new Date(Date.now() + 2 * 3600_000).toISOString(), message: "Tabbit 登录已失效（401），请重新登录后再签到" };
        }
        if (e?.status === 403 || isCaptchaMsg(e?.message)) {
          return { outcome: "captcha", signIn: "kept", until: new Date(Date.now() + 4 * 3600_000).toISOString(), message: "Tabbit 签到预查触发人机/风控验证，请在官方网页完成验证后手动重试" };
        }
        if (e?.status === 429) {
          const backoff = Math.max(60 * 60_000, parseRetryAfterMs(e?.retryAfter, 60 * 60_000));
          return { outcome: "failed", signIn: "kept", until: new Date(Date.now() + backoff).toISOString(), message: "Tabbit 签到预查触发限流（429），已退避至少 1 小时后再试" };
        }
        return failLater(2, `Tabbit 签到预查失败：${String(e?.message || e).slice(0, 140)}（2 小时后自动重试）`);
      }

      const row = (pre.status?.results ?? [])[0];
      if (!row || row.activity_open === false) {
        return { outcome: "inactive", signIn: "kept", until: nextTabbitBjIso(Date.now()), message: "Tabbit 签到活动当前未开放（已排入次日自动重查）" };
      }
      if (row.signed_today === true) {
        writeSigninStatusCache(c.origin, c.cookie, pre.status);
        const days = Number(row.signed_days) || undefined;
        const reward = extractSigninReward(row);
        return {
          outcome: "done",
          signIn: "kept",
          ...(days ? { streak: days } : {}),
          ...(reward !== undefined && reward > 0 ? { credit: reward } : {}),
          until: nextTabbitBjIso(Date.now()),
          message: `今日已签到${days ? ` · 连续 ${days} 天` : ""}`,
        };
      }

      // 2. 拟人延迟 1–2s 后发起一次领取
      await sleep(1000 + Math.floor(Math.random() * 1000));
      let claimRes = null;
      let claimText = "";
      try {
        const body = JSON.stringify({ request_no: crypto.randomUUID(), scene_codes: ["desktop_pet"] });
        const r = await httpFetch(`${c.origin}${SIGNIN_CLAIM_PATH}`, {
          method: "POST",
          headers: tabbitCheckinHeaders(c.origin, c.cookie, { "Content-Type": "application/json" }),
          body,
          timeoutMs: 25_000,
        });
        claimRes = r;
        const rr = await readJsonSafe(r);
        claimText = rr.text || "";
        claimRes.json = rr.json;
      } catch (e) {
        return failLater(2, `Tabbit 签到请求网络异常：${String(e?.message || e).slice(0, 120)}（2 小时后自动重试）`);
      }

      if (claimRes.status === 401) {
        const authMsg = isExplicitAuthMsg(claimText) || claimRes.json?.detail === "missing bearer token";
        if (authMsg) {
          return { outcome: "failed", signIn: "expired", until: new Date(Date.now() + 2 * 3600_000).toISOString(), message: "Tabbit 登录已失效（401），请重新登录后再签到" };
        }
      }
      if (claimRes.status === 403 || isCaptchaMsg(claimText)) {
        if (isCaptchaMsg(claimText)) {
          return { outcome: "captcha", signIn: "kept", until: new Date(Date.now() + 4 * 3600_000).toISOString(), message: "Tabbit 签到触发滑块/人机验证，请在官方网页完成验证后手动重试" };
        }
        return failLater(4, "Tabbit 签到返回 403（风控或权限限制，登录态保留，4 小时后重试）", "kept");
      }
      if (claimRes.status === 429) {
        const ra = claimRes.headers.get("retry-after");
        const backoff = Math.max(60 * 60_000, parseRetryAfterMs(ra, 60 * 60_000));
        return { outcome: "failed", signIn: "kept", until: new Date(Date.now() + backoff).toISOString(), message: "Tabbit 签到触发限流（429），已退避至少 1 小时后再试" };
      }

      // 3. 领取成功后等 800ms 回查 status 确认 signed_today === true 才报 claimed
      await sleep(800);
      const confirm = await readTabbitSigninStatus(c.origin, c.cookie).catch(() => null);
      const confirmRow = confirm?.status?.results?.[0];
      const reward = extractSigninReward(confirmRow, claimRes.json?.results?.[0], row);
      const days = Number(confirmRow?.signed_days ?? claimRes.json?.results?.[0]?.signed_days ?? row?.signed_days) || undefined;
      if (confirmRow?.signed_today === true) {
        if (confirm?.status) writeSigninStatusCache(c.origin, c.cookie, confirm.status);
        return {
          outcome: "claimed",
          signIn: "kept",
          ...(reward !== undefined && reward > 0 ? { credit: reward } : {}),
          ...(days ? { streak: days } : {}),
          until: nextTabbitBjIso(Date.now()),
          message: `签到成功${reward ? ` +${reward} 积分` : ""}${days ? ` · 连续 ${days} 天` : ""}`,
        };
      }
      const word = claimRes.json?.results?.[0]?.sign_in_result || `HTTP ${claimRes.status}`;
      return failLater(2, `Tabbit 签到未确认到账（上游返回 ${String(word).slice(0, 60)}），已保留登录态并安排 2 小时后重查`);
    } catch (e) {
      return failLater(2, `Tabbit 签到异常：${String(e?.message || e).slice(0, 140)}（2 小时后自动重试）`);
    }
  })().finally(() => { checkinInflight.delete(key); });
  checkinInflight.set(key, task);
  return task;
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
    const isHtml = /<html|<!doctype html|captcha/i.test(text);
    const explicitAuthInvalid = r.status === 401 && !isHtml && /请先登录|未登录|token.*(expired|invalid)|登录已过期|请先登陆|unauthorized|invalid_token|missing bearer token/i.test(text);
    return { ok: r.status === 200, status: r.status, text, explicitAuthInvalid };
  } catch (e) {
    return { ok: false, status: 0, networkError: true, error: String(e?.message || e) };
  }
}

/** 只读校验 token 归属真实用户：优先 /proxy/v0/user/base-info，失败再试配额接口。 */
async function verifyTokenForCredential(parsed) {
  try {
    const r = await httpFetch(`${parsed.origin}${BASE_INFO_PATH}`, {
      headers: { ...baseHeaders(parsed.origin, parsed.cookie), Referer: `${parsed.origin}/newtab` },
      timeoutMs: 12_000,
    });
    if (r.status === 401) return { ok: false, reason: "401" };
    if (r.status === 200) {
      const txt = await r.text().catch(() => "");
      if (txt && !/<html|<!doctype/i.test(txt)) return { ok: true, source: "base-info" };
    }
  } catch {}
  const q = await probeTokenStatus(parsed.origin, parsed.cookie);
  if (q.ok) return { ok: true, source: "quota" };
  return { ok: false, reason: q.explicitAuthInvalid ? "401" : `status:${q.status}` };
}

/** 登录时校验：上游明确 401 拒绝登录；网络瞬态/403/429 风控按配额探测结果判定。 */
async function verifyTokenOrThrow(parsed) {
  const v = await verifyTokenForCredential(parsed);
  if (!v.ok && v.reason === "401") {
    throw new Error("Tabbit token 未通过上游登录校验（401 请先登录），请确认已登录正式账号而非游客态");
  }
  if (!v.ok) {
    // 进一步用配额接口确认，兼容 base-info 限流/不可达场景
    const r = await probeTokenStatus(parsed.origin, parsed.cookie);
    if (r.status === 401 && r.explicitAuthInvalid) {
      throw new Error("Tabbit token 未通过上游登录校验（401 请先登录），请确认 Cookie 完整或重新登录后重试");
    }
  }
  return v;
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
  openaiCompletionJson,
  openaiSseResponse,
  createToolStreamParser,
  tbMakeToolOptions,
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
  setCdpPageEvaluator(fn) { cdpPageEvaluator = fn || cdpDefaultEval; },
  runTabbitCheckin,
  readTabbitSigninStatus,
  LOGIN_URLS,
  ORIGINS,
  clearCaches() { signKeyCache.clear(); signKeyInflight.clear(); modelCatalogCache.clear(); refreshInflight.clear(); masterKeyCache.clear(); signinStatusCache.clear(); },
};
