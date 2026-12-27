import "../../shared/ui.css";
import { brand, button, el, icon, type Icon } from "../../shared/ui";
import { arena } from "./arena";
import { approvalLab } from "./approval";
import { ledger } from "./ledger";
import { navGuardTab } from "./navguard";
import { quintetTab } from "./quintet-tab";
import { xray } from "./xray";

const book = ledger();
const demo = arena(book);
const viewport = el("span", "mono");
const size = () => { viewport.textContent = innerWidth + " × " + innerHeight; };
window.addEventListener("resize", size);
size();
const header = brand("Browser Playground",
  el("div", "row device", icon("screen", 16), viewport),
  el("div", "row crypto", icon("key", 16), "Ed25519"),
  el("span", "pill good", el("i", "led"), "Live DOM"));

const tabs = el("nav", "tabs wrap");
tabs.setAttribute("role", "tablist");
tabs.setAttribute("aria-label", "Playground tools");
const main = el("main", "wrap");
const tools: [string, Icon, string, string, HTMLElement][] = [
  ["TOCTOU Arena", "arena", "Live TOCTOU Arena", "Seal Save Draft, toggle an attack, then fire the agent click to compare outcomes.", demo.view],
  ["DOM X-Ray", "scan", "Hidden DOM & AXTree X-Ray", "Audit a customer support ticket for instructions hidden from human readers.", xray()],
  ["Approval Lab", "key", "WYSIWYS Approval Lab", "Sign what you see, then change the wire details and verify the approval again.", approvalLab(book)],
  ["Receipt Ledger", "ledger", "Receipt Ledger & HTML Audit", "Check this session’s signed actions and scan HTML for hidden instructions.", book.view],
  ["Nav & Upload (v0.3)", "shield", "Navigation SSRF, Download & File-Upload Airlock", "Test real @domclamp/core v0.3.0 guards against IMDS SSRF, double-extension droppers, and ../.env upload exfiltration.", navGuardTab()],
  ["Quintet Proof (v0.5)", "ledger", "5-Plane Autonomous Agent Safety Quintet Proof Studio", "Live Web Crypto Ed25519 verification across ShroudKey + AlibiLock + RowLatch + IdemSeal + DomClamp with 1-byte tamper pinpointing & unified W3C OTLP trace export.", quintetTab()],
];
function activate(index: number) {
  Array.from(tabs.children).forEach((tab, i) => {
    tab.setAttribute("aria-selected", String(index === i));
    (tab as HTMLElement).tabIndex = i === index ? 0 : -1;
    (main.children[i] as HTMLElement).hidden = index !== i;
  });
}
tools.forEach(([name, glyph, title, subtitle, view], i) => {
  const tab = button(name, "tab", glyph);
  tab.id = "tab-" + i;
  if (i === 3) tab.append(book.count);
  tab.setAttribute("role", "tab");
  tab.setAttribute("aria-controls", "panel-" + i);
  tab.addEventListener("click", () => activate(i));
  tab.addEventListener("keydown", ev => {
    const next = { ArrowRight: (i + 1) % tools.length, ArrowLeft: (i + tools.length - 1) % tools.length,
      Home: 0, End: tools.length - 1 }[ev.key];
    if (next === undefined) return;
    ev.preventDefault();
    activate(next);
    (tabs.children[next] as HTMLElement).focus();
  });
  const lead = el("div", "lead", el("div", "", el("h1", "", title), el("p", "", subtitle)));
  if (i === 0) lead.append(demo.reset);
  const panel = el("section", "", lead, view);
  panel.id = "panel-" + i;
  panel.setAttribute("role", "tabpanel");
  panel.setAttribute("aria-labelledby", tab.id);
  tabs.append(tab);
  main.append(panel);
});

const footer = el("footer", "wrap scope",
  el("div", "row", icon("info", 16), el("strong", "", "Honest Engineering Scope")),
  el("p", "", "Browser/CDP agents only. Native desktop windows are out of scope. DomClamp reduces hidden-channel prompt injection. Plainly visible instructions are out of scope. Cross-origin OOPIFs, closed shadow roots, <canvas> and raster background-image surfaces fail closed with OPAQUE_SURFACE_BLOCKED."));
activate(0);
document.body.replaceChildren(header, el("div", "tabbar", tabs), main, footer);
