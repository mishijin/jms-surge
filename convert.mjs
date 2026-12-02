// JustMySocks subscription -> Surge config converter
// Run: JMS_SUB="<subscription-url>" node convert.mjs
// Output: dist/<SECRET_PATH>/surge.conf
import fs from "node:fs";

const SECRET_PATH = "k7f2n9q4x8v3m5p1";
const CHINA_MAX = "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Surge/ChinaMax/ChinaMax.list";

function b64(s) {
  let t = String(s).replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  return Buffer.from(t, "base64").toString("utf8");
}
function sanitizeName(s) {
  return String(s).replace(/[=,\r\n]/g, " ").trim();
}
function makeTag(frag, server) {
  const m = frag.match(/@\s*(c6s[\w]+)/);
  if (m) return m[1];
  return sanitizeName(frag).slice(0, 24) || server;
}
function esc(s) {
  return String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function parseLines(text) {
  const nodes = [];
  const seen = new Set();
  for (const line of text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)) {
    if (line.startsWith("ss://")) {
      let rest = line.slice(5);
      let frag = "";
      const h = rest.indexOf("#");
      if (h >= 0) { frag = rest.slice(h + 1); rest = rest.slice(0, h); }
      let method = "", password = "", hp = rest;
      if (rest.includes("@")) {
        const at = rest.indexOf("@");
        let info = rest.slice(0, at);
        try { const d = b64(info); if (d.includes(":") && !/[^\x20-\x7e]/.test(d)) info = d; } catch {}
        const m = info.indexOf(":");
        method = info.slice(0, m);
        password = info.slice(m + 1);
        hp = rest.slice(at + 1);
        const q = hp.indexOf("?"); if (q >= 0) hp = hp.slice(0, q);
      } else {
        const d = b64(rest);
        const m = d.indexOf(":");
        const at = d.lastIndexOf("@");
        method = d.slice(0, m);
        password = d.slice(m + 1, at);
        hp = d.slice(at + 1);
      }
      const c = hp.lastIndexOf(":");
      const server = hp.slice(0, c);
      const port = hp.slice(c + 1);
      let name = "JMS-" + makeTag(decodeURIComponent(frag), server);
      let un = name, i = 2;
      while (seen.has(un)) un = name + "-" + (i++);
      seen.add(un);
      nodes.push({ name: un, line: un + " = ss, " + server + ", " + port + ", encrypt-method=" + method + ", password=\"" + esc(password) + "\", udp-relay=true" });
    } else if (line.startsWith("vless://") || line.startsWith("trojan://")) {
      const u = new URL(line);
      const proto = u.protocol.replace(":", "");
      const frag = decodeURIComponent((u.hash || "").replace(/^#/, ""));
      const server = u.hostname;
      const port = u.port || "443";
      let name = "JMS-" + makeTag(frag, server);
      let un = name, i = 2;
      while (seen.has(un)) un = name + "-" + (i++);
      seen.add(un);
      const params = [];
      if (proto === "vless") {
        params.push("username=" + decodeURIComponent(u.username));
        const flow = u.searchParams.get("flow");
        if (flow) params.push("flow=" + flow);
        const sec = u.searchParams.get("security");
        const pbk = u.searchParams.get("pbk");
        const sid = u.searchParams.get("sid");
        if (sec === "reality" && pbk) {
          params.push("sni=" + (u.searchParams.get("sni") || server));
          params.push("reality-public-key=" + pbk);
          if (sid) params.push("reality-short-id=" + sid);
        } else if (sec === "tls" || u.searchParams.get("sni")) {
          params.push("tls=true");
          if (u.searchParams.get("sni")) params.push("sni=" + u.searchParams.get("sni"));
        }
        const fp = u.searchParams.get("fp");
        if (fp === "chrome") params.push("client-fingerprint=chromium-155");
        const type = u.searchParams.get("type");
        if (type === "ws") {
          params.push("ws=true");
          if (u.searchParams.get("path")) params.push("ws-path=" + u.searchParams.get("path"));
        } else if (type === "grpc") {
          params.push("grpc=true");
          if (u.searchParams.get("serviceName")) params.push("grpc-service-name=" + u.searchParams.get("serviceName"));
        }
      } else {
        params.push("password=\"" + esc(decodeURIComponent(u.username)) + "\"");
        if (u.searchParams.get("sni")) params.push("sni=" + u.searchParams.get("sni"));
        if (u.searchParams.get("security") === "tls") params.push("tls=true");
        if (u.searchParams.get("type") === "ws") {
          params.push("ws=true");
          if (u.searchParams.get("path")) params.push("ws-path=" + u.searchParams.get("path"));
        }
      }
      nodes.push({ name: un, line: un + " = " + proto + ", " + server + ", " + port + ", " + params.join(", ") });
    }
  }
  return nodes;
}

function managedUrl() {
  const gr = process.env.GITHUB_REPOSITORY || "";
  const m = gr.split("/");
  if (m.length === 2 && m[0] && m[1]) {
    return "https://" + m[0] + ".github.io/" + m[1] + "/" + SECRET_PATH + "/surge.conf";
  }
  return "";
}

export function buildConf(nodes) {
  const out = [];
  const mu = managedUrl();
  if (mu) out.push("#!MANAGED-CONFIG " + mu + " interval=1800");
  out.push("#!name=JustMySocks");
  out.push("#!desc=JustMySocks -> Surge (auto-generated)");
  out.push("");
  out.push("[General]");
  out.push("loglevel = notify");
  out.push("dns-server = system, 223.5.5.5, 119.29.29.29");
  out.push("skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local, *.lan, captive.apple.com");
  out.push("exclude-simple-hostnames = true");
  out.push("ipv6 = false");
  out.push("internet-test-url = http://www.gstatic.com/generate_204");
  out.push("proxy-test-url = http://www.gstatic.com/generate_204");
  out.push("test-timeout = 3");
  out.push("");
  out.push("[Proxy]");
  for (const n of nodes) out.push(n.line);
  const names = nodes.map((n) => n.name).join(", ");
  out.push("");
  out.push("[Proxy Group]");
  out.push("JMS = select, Auto, DIRECT, " + names);
  out.push("Auto = url-test, " + names + ", url = http://www.gstatic.com/generate_204, interval = 300, tolerance = 50");
  out.push("");
  out.push("[Rule]");
  out.push("RULE-SET," + CHINA_MAX + ",DIRECT");
  out.push("GEOIP,CN,DIRECT");
  out.push("FINAL,JMS");
  return out.join("\n") + "\n";
}

export function convert(raw) {
  let text = String(raw).trim();
  try {
    const d = b64(text);
    if (/^(ss|ssr|trojan|vmess|vless):\/\//m.test(d)) text = d;
  } catch {}
  return buildConf(parseLines(text));
}

async function main() {
  const sub = process.env.JMS_SUB;
  if (!sub || !sub.trim()) {
    console.error("ERROR: JMS_SUB secret is missing or empty. Add it at repo Settings -> Secrets and variables -> Actions, name exactly 'JMS_SUB'.");
    process.exit(1);
  }
  let res;
  try {
    res = await fetch(sub.trim(), { headers: { "User-Agent": "Surge/5 (profile updater)" } });
  } catch (e) {
    console.error("ERROR: failed to fetch subscription URL:", e.message);
    process.exit(1);
  }
  if (!res.ok) {
    console.error("ERROR: subscription fetch returned HTTP " + res.status);
    process.exit(1);
  }
  const conf = convert(await res.text());
  const nodeCount = (conf.match(/^[^#\n][^=]* = (ss|vless|trojan|vmess),/gm) || []).length;
  if (nodeCount === 0) {
    console.error("ERROR: no nodes parsed from subscription.");
    process.exit(1);
  }
  const dir = "dist/" + SECRET_PATH;
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(dir + "/surge.conf", conf);
  console.log("OK: wrote " + dir + "/surge.conf (" + nodeCount + " nodes)");
}
if (process.env.GITHUB_ACTIONS === "true") await main();
