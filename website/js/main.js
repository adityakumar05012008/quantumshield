// Page behaviour: the menu, the galaxy, the lattice drawing, and the two sets of tabs.
// Everything here only enhances the page: without scripts every section still reads in full.

import { GalaxyEngine } from "./galaxy.js";
import { startLattice } from "./lattice.js";

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

/* ---------- Navigation ---------- */

function setupNav() {
  const nav = document.getElementById("nav");
  const toggle = nav?.querySelector(".nav-toggle");
  const links = document.getElementById("nav-links");
  if (!nav || !toggle || !links) return;

  toggle.hidden = false;
  const close = () => {
    nav.classList.remove("open");
    toggle.setAttribute("aria-expanded", "false");
  };
  toggle.addEventListener("click", () => {
    const open = !nav.classList.contains("open");
    nav.classList.toggle("open", open);
    toggle.setAttribute("aria-expanded", String(open));
  });
  links.addEventListener("click", (e) => {
    if (e.target instanceof Element && e.target.closest("a")) close();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && nav.classList.contains("open")) {
      close();
      toggle.focus();
    }
  });

  let pending = false;
  const onScroll = () => {
    if (pending) return;
    pending = true;
    requestAnimationFrame(() => {
      pending = false;
      nav.classList.toggle("scrolled", window.scrollY > 40);
    });
  };
  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  // Marks the menu entry for the section in view. Sections without an entry of their own
  // count towards the nearest topic.
  const entries = [...links.querySelectorAll('ul a[href^="#"]')];
  const byId = new Map(entries.map((a) => [a.getAttribute("href").slice(1), a]));
  const topic = {
    intro: "top",
    how: "technology",
    quantum: "technology",
    privacy: "security",
    preview: "features",
    "get-started": "about",
    faq: "about",
  };
  const sections = [...document.querySelectorAll("main > section[id]")];
  const seen = new IntersectionObserver(
    (list) => {
      for (const entry of list) {
        if (!entry.isIntersecting) continue;
        const link = byId.get(topic[entry.target.id] ?? entry.target.id);
        if (!link) continue;
        for (const a of entries) a.removeAttribute("aria-current");
        link.setAttribute("aria-current", "true");
      }
    },
    { rootMargin: "-45% 0px -50% 0px" },
  );
  for (const s of sections) seen.observe(s);
}

/* ---------- Galaxy ---------- */

// Core to rim: warm white with a golden touch, then magenta, purple, violet, blue and cyan.
const PALETTE = ["#fff6e6", "#ffe2b3", "#f4c6f2", "#db65d8", "#b05cff", "#9b4dff", "#7536d9", "#5a6cf0", "#438bff", "#63d9ff"];

function setupGalaxy() {
  const canvas = document.getElementById("galaxy");
  const hero = document.getElementById("top");
  if (!(canvas instanceof HTMLCanvasElement) || !hero || !canvas.getContext) return;

  const layout = () => {
    const w = window.innerWidth;
    const h = hero.clientHeight || window.innerHeight;
    const narrow = w < 760;
    const radius = narrow ? Math.min(w * 0.8, h * 0.36) : Math.min(w * 0.34, h * 0.6);
    return {
      narrow,
      centerX: narrow ? 0.5 : 0.66,
      centerY: narrow ? 0.3 : 0.52,
      size: radius / (Math.max(w, h) / 2),
      particleCount: narrow ? 3800 : 7000,
    };
  };

  let base = layout();
  const options = (scroll) => ({
    palette: PALETTE,
    particleCount: base.particleCount,
    rotationSpeed: 0.24,
    centerX: base.centerX,
    centerY: base.centerY,
    size: base.size * (1 + scroll * 0.12),
    tilt: 0.5 + scroll * 0.22,
    brightness: 1.05 - scroll * 0.35,
    coreGlow: 1.15,
    arms: 2,
    starDensity: base.narrow ? 18 : 24,
  });

  const engine = new GalaxyEngine(canvas, options(0));

  // Scrolling tilts the galaxy away and dims it a little.
  let pending = false;
  let lastScroll = -1;
  const onScroll = () => {
    if (pending || reduceMotion.matches) return;
    pending = true;
    requestAnimationFrame(() => {
      pending = false;
      const p = Math.max(0, Math.min(1, window.scrollY / (hero.clientHeight || 1)));
      if (p >= 1 && lastScroll >= 1) return;
      if (Math.abs(p - lastScroll) < 0.01) return;
      lastScroll = p;
      engine.setOptions(options(p));
    });
  };
  window.addEventListener("scroll", onScroll, { passive: true });

  let resizeTimer = 0;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(() => {
      base = layout();
      lastScroll = -1;
      engine.setOptions(options(Math.max(0, Math.min(1, window.scrollY / (hero.clientHeight || 1)))));
    }, 150);
  });

  // A click in the open sky sends a ripple out from that point.
  hero.addEventListener("click", (e) => {
    if (e.target instanceof Element && e.target.closest("a, button, .status-line")) return;
    const b = canvas.getBoundingClientRect();
    engine.pulse(e.clientX - b.left, e.clientY - b.top);
  });
}

/* ---------- Tabs (steps and screens) ---------- */

/**
 * Turns a list of buttons and a list of panels into tabs, following the ARIA tabs pattern
 * (arrow keys, Home and End move between tabs; the selected tab is the only one in the tab order).
 */
function makeTabs(tablist, panels, { initial = 0, onSelect } = {}) {
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];
  if (tabs.length === 0 || tabs.length !== panels.length) return null;
  tablist.hidden = false;
  panels.forEach((panel, i) => {
    panel.setAttribute("role", "tabpanel");
    panel.setAttribute("tabindex", "0");
    panel.setAttribute("aria-labelledby", tabs[i].id);
    panel.removeAttribute("aria-label");
  });

  let current = -1;
  const select = (i, focus = false) => {
    i = (i + tabs.length) % tabs.length;
    current = i;
    tabs.forEach((tab, k) => {
      tab.setAttribute("aria-selected", String(k === i));
      tab.tabIndex = k === i ? 0 : -1;
      panels[k].hidden = k !== i;
    });
    if (focus) tabs[i].focus();
    onSelect?.(i);
  };

  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => select(i));
    tab.addEventListener("keydown", (e) => {
      const keys = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: tabs.length - 1 };
      if (e.key in keys) {
        e.preventDefault();
        select(keys[e.key], true);
      }
    });
  });
  select(initial);
  return { select: (i) => select(i), current: () => current };
}

function setupFlow() {
  const flow = document.getElementById("flow");
  const tablist = flow?.querySelector(".steps-tabs");
  const list = flow?.querySelector(".steps");
  if (!flow || !tablist || !list) return;
  const panels = [...list.querySelectorAll(".step")];
  list.setAttribute("role", "none");
  list.classList.add("ready");
  const tabs = makeTabs(tablist, panels, {
    initial: Number(flow.dataset.step || 1) - 1,
    onSelect: (i) => {
      flow.dataset.step = String(i + 1);
    },
  });
  if (!tabs) return;
  const stepNav = flow.querySelector(".step-nav");
  if (stepNav) {
    stepNav.hidden = false;
    stepNav.addEventListener("click", (e) => {
      const go = e.target instanceof Element ? e.target.closest("[data-go]")?.getAttribute("data-go") : null;
      if (go) tabs.select(tabs.current() + (go === "next" ? 1 : -1));
    });
  }
}

function setupPreview() {
  const root = document.getElementById("preview-tabs");
  const tablist = root?.querySelector(".preview-tabs");
  const screens = root?.querySelector(".screens");
  if (!root || !tablist || !screens) return;
  screens.classList.add("ready");
  makeTabs(tablist, [...screens.querySelectorAll(".screen")]);
}

/* ---------- Start ---------- */

function start() {
  setupNav();
  try {
    setupGalaxy();
  } catch {
    // The still background behind the canvas stays in place.
  }
  const lattice = document.querySelector(".lattice");
  if (lattice) {
    try {
      startLattice(lattice);
    } catch {
      // The explanation beside the drawing stays readable.
    }
  }
  setupFlow();
  setupPreview();
}

start();
