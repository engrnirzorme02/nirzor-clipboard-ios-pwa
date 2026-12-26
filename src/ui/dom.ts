/**
 * Safe DOM builder — uses ONLY `createElement` + `textContent` + `setAttribute`.
 * Zero `innerHTML`, zero inline `style=` HTML attributes (dynamic swatches use CSSOM `setProperty`).
 */

type Child = Node | string | number | null | undefined | false;

type EventHandler = (event: Event) => void;

export interface ElementProps {
  className?: string;
  id?: string;
  testId?: string;
  type?: string;
  value?: string;
  placeholder?: string;
  href?: string;
  rel?: string;
  target?: string;
  accept?: string;
  role?: string;
  title?: string;
  rows?: number;
  name?: string;
  min?: string;
  max?: string;
  step?: string;
  checked?: boolean;
  disabled?: boolean;
  readOnly?: boolean;
  required?: boolean;
  autofocus?: boolean;
  autocomplete?: string;
  src?: string;
  alt?: string;
  width?: number;
  height?: number;
  attrs?: Record<string, string>;
  dataset?: Record<string, string>;
  cssVars?: Record<string, string>;
  on?: Record<string, EventHandler>;
}

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: ElementProps | null = null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);

  if (props) {
    if (props.className) el.className = props.className;
    if (props.id) el.id = props.id;
    if (props.testId) el.setAttribute('data-testid', props.testId);
    if (props.role) el.setAttribute('role', props.role);
    if (props.title) el.title = props.title;
    if (props.type) el.setAttribute('type', props.type);
    if (props.name) el.setAttribute('name', props.name);
    if (props.href !== undefined) el.setAttribute('href', props.href);
    if (props.rel) el.setAttribute('rel', props.rel);
    if (props.target) el.setAttribute('target', props.target);
    if (props.accept) el.setAttribute('accept', props.accept);
    if (props.placeholder !== undefined) el.setAttribute('placeholder', props.placeholder);
    if (props.min !== undefined) el.setAttribute('min', props.min);
    if (props.max !== undefined) el.setAttribute('max', props.max);
    if (props.step !== undefined) el.setAttribute('step', props.step);
    if (props.autocomplete) el.setAttribute('autocomplete', props.autocomplete);
    if (props.src) el.setAttribute('src', props.src);
    if (props.alt !== undefined) el.setAttribute('alt', props.alt);
    if (props.width !== undefined) el.setAttribute('width', String(props.width));
    if (props.height !== undefined) el.setAttribute('height', String(props.height));
    if (props.rows !== undefined && el instanceof HTMLTextAreaElement) {
      el.rows = props.rows;
    }
    if (props.readOnly && (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) {
      el.readOnly = true;
    }
    if (props.required && (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement)) {
      el.required = true;
    }
    if (props.autofocus) {
      el.setAttribute('autofocus', '');
    }
    if (props.disabled && 'disabled' in el) {
      (el as HTMLButtonElement).disabled = true;
    }
    if (props.checked !== undefined && el instanceof HTMLInputElement) {
      el.checked = props.checked;
    }
    if (props.value !== undefined && (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement || el instanceof HTMLOptionElement)) {
      el.value = props.value;
    }
    if (props.attrs) {
      for (const [key, val] of Object.entries(props.attrs)) {
        el.setAttribute(key, val);
      }
    }
    if (props.dataset) {
      for (const [key, val] of Object.entries(props.dataset)) {
        el.setAttribute(`data-${key}`, val);
      }
    }
    if (props.cssVars) {
      for (const [key, val] of Object.entries(props.cssVars)) {
        el.style.setProperty(key, val);
      }
    }
    if (props.on) {
      for (const [eventName, handler] of Object.entries(props.on)) {
        el.addEventListener(eventName, handler);
      }
    }
  }

  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (child instanceof Node) {
      el.appendChild(child);
    } else {
      el.appendChild(document.createTextNode(String(child)));
    }
  }

  return el;
}

export function clearAndAppend(parent: HTMLElement, ...children: Child[]): void {
  parent.replaceChildren();
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    parent.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

let swatchSheet: CSSStyleSheet | null = null;
const registeredSwatches = new Map<string, string>();

function getSwatchClass(color: string): string {
  const normalized = color.trim().toLowerCase();
  const existing = registeredSwatches.get(normalized);
  if (existing) return existing;

  const slug = normalized.replace(/[^a-z0-9]/g, '_');
  const className = `nzcb-sw-${slug}`;
  registeredSwatches.set(normalized, className);

  if (typeof document !== 'undefined' && typeof CSSStyleSheet === 'function' && 'adoptedStyleSheets' in document) {
    if (!swatchSheet) {
      swatchSheet = new CSSStyleSheet();
      document.adoptedStyleSheets = [...document.adoptedStyleSheets, swatchSheet];
    }
    try {
      swatchSheet.insertRule(`.${className} { background-color: ${normalized}; }`, swatchSheet.cssRules.length);
    } catch {
      // Ignore invalid color tokens.
    }
  }
  return className;
}

export function makeColorSwatch(hex: string): HTMLSpanElement {
  const safeHex = /^#[0-9a-fA-F]{3,8}$|^rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}(?:\s*,\s*(?:0|1|0?\.\d+))?\s*\)$/i.test(hex.trim())
    ? hex.trim()
    : '#0284c7';
  const swatch = document.createElement('span');
  swatch.className = `color-swatch ${getSwatchClass(safeHex)}`;
  swatch.setAttribute('aria-hidden', 'true');
  swatch.setAttribute('data-testid', 'clip-color-swatch');
  return swatch;
}
