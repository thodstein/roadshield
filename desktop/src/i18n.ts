// RU/EN localization for the Desktop UI (P1.7 parity with Android).
// The React tree keeps Russian keys in code; a generated dictionary (i18n.generated.ts) is
// applied to the DOM text nodes and user-facing attributes, with a MutationObserver keeping
// dynamically rendered strings translated. Switching to RU restores the original Russian text.
import { EN_DYNAMIC, EN_EXACT } from "./i18n.generated";

export type UiLanguage = "ru" | "en";

const STORAGE_KEY = "roadshield.language";
const TRANSLATED_ATTRS = ["placeholder", "title", "aria-label", "aria-description"] as const;
const SKIP_TEXT_TAGS = new Set(["TEXTAREA", "INPUT", "PRE", "CODE", "SCRIPT", "STYLE", "NOSCRIPT"]);
const SKIP_ATTR_TAGS = new Set(["PRE", "CODE", "SCRIPT", "STYLE", "NOSCRIPT"]);

let currentLanguage: UiLanguage = "ru";
let dynamicPatterns: Array<[RegExp, string]> | null = null;
const listeners = new Set<(lang: UiLanguage) => void>();
const textStates = new WeakMap<Text, { original: string; translated: string }>();
const attrStates = new WeakMap<Element, Map<string, { original: string; translated: string }>>();
let observer: MutationObserver | null = null;
let pendingKick = false;

export function normalizeLanguage(value?: string | null): UiLanguage {
  return (value ?? "").trim().toLowerCase().startsWith("en") ? "en" : "ru";
}

export function getLanguage(): UiLanguage {
  return currentLanguage;
}

export function subscribeLanguage(listener: (lang: UiLanguage) => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function collapse(value: string): string {
  return value.replace(/\s+/g, " ").trim();
}

/** Translates a Russian string to English. Unknown strings are returned unchanged. */
export function translateUi(text: string, language: UiLanguage = currentLanguage): string {
  if (language !== "en" || !text) return text;
  const direct = EN_EXACT[text];
  if (direct !== undefined) return direct;
  const collapsed = collapse(text);
  if (!collapsed) return text;
  const exact = EN_EXACT[collapsed];
  if (exact !== undefined) return exact;
  if (!dynamicPatterns) {
    dynamicPatterns = EN_DYNAMIC.map(([source, replacement]) => [new RegExp(source), replacement]);
  }
  for (const [pattern, replacement] of dynamicPatterns) {
    if (pattern.test(collapsed)) return collapsed.replace(pattern, replacement);
  }
  return text;
}

function ensureDynamic(): void {
  if (!dynamicPatterns) {
    dynamicPatterns = EN_DYNAMIC.map(([source, replacement]) => [new RegExp(source), replacement]);
  }
}

/** Fast check used by tests/tools: true when the string has a translation (exact or dynamic). */
export function hasTranslation(text: string): boolean {
  if (EN_EXACT[text] !== undefined) return true;
  const collapsed = collapse(text);
  if (EN_EXACT[collapsed] !== undefined) return true;
  ensureDynamic();
  return (dynamicPatterns ?? []).some(([pattern]) => pattern.test(collapsed));
}

function insideSkipped(node: Node, tags: Set<string>): boolean {
  let el: Element | null = node.nodeType === Node.ELEMENT_NODE ? (node as Element) : node.parentElement;
  while (el) {
    if (tags.has(el.tagName)) return true;
    if (el.hasAttribute("data-no-i18n")) return true;
    el = el.parentElement;
  }
  return false;
}

function processText(node: Text): void {
  if (typeof Node === "undefined") return;
  if (insideSkipped(node, SKIP_TEXT_TAGS)) return;
  const current = node.nodeValue ?? "";
  let state = textStates.get(node);
  if (!state) {
    state = { original: current, translated: translateUi(current, "en") };
    textStates.set(node, state);
  } else if (current !== state.original && current !== state.translated) {
    // React rendered a new dynamic value (counts, messages, etc.).
    state = { original: current, translated: translateUi(current, "en") };
    textStates.set(node, state);
  }
  const target = currentLanguage === "en" ? state.translated : state.original;
  if (node.nodeValue !== target) node.nodeValue = target;
}

function processAttr(el: Element, name: string): void {
  if (insideSkipped(el, SKIP_ATTR_TAGS)) return;
  if (!(TRANSLATED_ATTRS as readonly string[]).includes(name)) return;
  const current = el.getAttribute(name);
  if (current === null || current === "") return;
  let map = attrStates.get(el);
  if (!map) {
    map = new Map();
    attrStates.set(el, map);
  }
  let state = map.get(name);
  if (!state) {
    state = { original: current, translated: translateUi(current, "en") };
    map.set(name, state);
  } else if (current !== state.original && current !== state.translated) {
    state = { original: current, translated: translateUi(current, "en") };
    map.set(name, state);
  }
  const target = currentLanguage === "en" ? state.translated : state.original;
  if (current !== target) el.setAttribute(name, target);
}

function processNode(node: Node): void {
  if (node.nodeType === Node.TEXT_NODE) {
    processText(node as Text);
    return;
  }
  if (node.nodeType !== Node.ELEMENT_NODE) return;
  const el = node as Element;
  for (const attr of TRANSLATED_ATTRS) processAttr(el, attr);
  const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
  let current: Node | null = walker.currentNode;
  while (current) {
    if (current.nodeType === Node.TEXT_NODE) {
      processText(current as Text);
    } else if (current.nodeType === Node.ELEMENT_NODE) {
      for (const attr of TRANSLATED_ATTRS) processAttr(current as Element, attr);
    }
    current = walker.nextNode();
  }
}

function processMutations(mutations: MutationRecord[]): void {
  for (const mutation of mutations) {
    if (mutation.type === "childList") {
      mutation.addedNodes.forEach((node) => {
        if (node.isConnected) processNode(node);
      });
    } else if (mutation.type === "characterData") {
      const target = mutation.target as Text;
      if (target.isConnected) processText(target);
    } else if (mutation.type === "attributes" && mutation.attributeName) {
      const target = mutation.target as Element;
      if (target.isConnected) processAttr(target, mutation.attributeName);
    }
  }
}

function startObserver(): void {
  if (observer || typeof MutationObserver === "undefined") return;
  observer = new MutationObserver((mutations) => {
    if (pendingKick) return;
    pendingKick = true;
    queueMicrotask(() => {
      pendingKick = false;
      processMutations(mutations);
    });
  });
  observer.observe(document.documentElement, {
    subtree: true,
    childList: true,
    characterData: true,
    attributes: true,
    attributeFilter: [...TRANSLATED_ATTRS],
  });
}

function stopObserver(): void {
  if (!observer) return;
  observer.disconnect();
  observer = null;
}

function applyWholeDocument(): void {
  if (typeof document === "undefined" || !document.body) return;
  processNode(document.body);
}

/** Applies a language immediately, persists it and notifies subscribers. */
export function applyLanguage(language: string): UiLanguage {
  const next = normalizeLanguage(language);
  currentLanguage = next;
  try {
    if (typeof localStorage !== "undefined") localStorage.setItem(STORAGE_KEY, next);
  } catch {
    // localStorage may be unavailable in restricted WebView contexts; language still applies.
  }
  if (typeof document !== "undefined") {
    if (next === "en") {
      startObserver();
      applyWholeDocument();
    } else {
      applyWholeDocument();
      stopObserver();
    }
  }
  listeners.forEach((listener) => listener(next));
  return next;
}

/** Reads the persisted language and installs the observer for English on startup. */
export function initI18n(): UiLanguage {
  let stored: string | null = null;
  try {
    if (typeof localStorage !== "undefined") stored = localStorage.getItem(STORAGE_KEY);
  } catch {
    stored = null;
  }
  const next = normalizeLanguage(stored);
  currentLanguage = next;
  if (typeof document !== "undefined" && next === "en") {
    startObserver();
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", () => applyWholeDocument(), { once: true });
    } else {
      queueMicrotask(() => applyWholeDocument());
    }
  }
  return next;
}
