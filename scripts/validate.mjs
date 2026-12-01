import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const worker = readFileSync(new URL("../worker.js", import.meta.url), "utf8");
const pageModule = readFileSync(new URL("../page.js", import.meta.url), "utf8");
const prefix = "export const PAGE = ";
assert.ok(pageModule.startsWith(prefix), "page.js must export PAGE");
const serializedPage = pageModule.slice(prefix.length).trim();
const html = JSON.parse(serializedPage.endsWith(";") ? serializedPage.slice(0, -1) : serializedPage);
assert.ok(html.startsWith("<!doctype html>"), "PAGE must contain a complete HTML document");

const scriptStart = html.lastIndexOf("<script>");
const scriptEnd = html.lastIndexOf("</script>");
assert.ok(scriptStart >= 0 && scriptEnd > scriptStart, "PAGE must contain its application script");
const pageScript = html.slice(scriptStart + "<script>".length, scriptEnd);
new Function(pageScript);

const workerForParse = worker
  .replace('import { PAGE } from "./page.js";', 'const PAGE = "";')
  .replace('import { connect } from "cloudflare:sockets";', 'const connect = () => { throw new Error("Cloudflare sockets are runtime-only"); };')
  .replace("export default {", "return {");
new Function(workerForParse);

for (const route of [
  'path==="/api/bootstrap"',
  'path==="/api/orders"',
  'path==="/api/admin/orders"',
  "refundStatus=path.match",
  'path==="/api/admin/notifications"',
  'path==="/api/me/coupons"',
  'path==="/api/refunds"',
]) {
  assert.ok(worker.includes(route), `Missing expected route marker: ${route}`);
}

for (const feature of [
  "function faqSection()",
  "function couponEditor(",
  "function refundCards(",
  "async function markEmailFetched(",
  'if(t==="notifications")',
  'id="pCost"',
]) {
  assert.ok(html.includes(feature), `Missing expected UI feature: ${feature}`);
}

assert.ok(worker.includes("sha256"), "Slip checksum protection must remain enabled");
assert.ok(!worker.includes("GMAIL_APP_PASSWORD="), "Do not commit Gmail credentials");
console.log("ormorstore validation passed: Worker syntax, page syntax, key routes, and core UI features.");
