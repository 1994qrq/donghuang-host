import React from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { languageReady } from "./language";
import "./fonts.css";
import "./tokens.css";
import "./base.css";
import "./shell.css";
import "./home.css";
import "./pages.css";
import "./inbox.css";
import "./chat.css";
import "./ai.css";
import "./graph.css";
import "./vulnerabilities.css";
import "./protect.css";
import "./posture.css";
import "./wide.css";

void languageReady().then(() => createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
));
