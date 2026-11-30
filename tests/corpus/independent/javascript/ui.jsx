import React from "react";

export function Raw({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />; // EXPECT[XSS]
}

export function Text({ text }) {
  return <div>{text}</div>; // SAFE[XSS]
}

export function show(msg) {
  document.getElementById("out").innerHTML = msg; // EXPECT[XSS]
}

export function showSafe(msg) {
  document.getElementById("out").textContent = msg; // SAFE[XSS]
}

export function clear() {
  document.getElementById("out").innerHTML = ""; // SAFE[XSS]
}
