// Test cases for frontend.yml (`semgrep --test scanning/semgrep`). Not compiled or bundled.
/* eslint-disable */

export async function calls(path: string) {
  // ruleid: palisade-fetch-outside-api-client
  await fetch(path);
  // ruleid: palisade-fetch-outside-api-client
  await window.fetch("/api/v1/health");
  // ruleid: palisade-fetch-outside-api-client
  const xhr = new XMLHttpRequest();
  return xhr;
}

export function storage(token: string) {
  // ruleid: palisade-web-storage
  localStorage.setItem("token", token);
  // ruleid: palisade-web-storage
  sessionStorage.getItem("token");
  // ok: palisade-web-storage
  const inMemory = new Map<string, string>([["token", token]]);
  return inMemory;
}

export function Evidence({ snippet }: { snippet: string }) {
  // ruleid: palisade-raw-html
  const unsafe = <div dangerouslySetInnerHTML={{ __html: snippet }} />;
  // ok: palisade-raw-html
  const safe = <code>{snippet}</code>;
  return [unsafe, safe];
}

export function dom(el: HTMLElement, html: string) {
  // ruleid: palisade-raw-html
  el.innerHTML = html;
  // ok: palisade-raw-html
  el.textContent = html;
}

export function dynamic(source: string) {
  // ruleid: palisade-dynamic-code
  eval(source);
  // ruleid: palisade-dynamic-code
  const f = new Function(source);
  return f;
}

export function Styled() {
  // ruleid: palisade-inline-style
  const inline = <span style={{ color: "red" }}>x</span>;
  // ok: palisade-inline-style
  const classes = <span className="text-fail">x</span>;
  return [inline, classes];
}

export function navigate(next: string) {
  // ruleid: palisade-navigation-to-variable
  window.location.href = next;
  // ruleid: palisade-navigation-to-variable
  window.location.assign(next);
  // ok: palisade-navigation-to-variable
  window.location.assign("/login");
}
