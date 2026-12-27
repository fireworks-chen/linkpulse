import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@pikoloo/darwin-ui/styles.css";
import "./base.css";
import "./index.css";
import { App } from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>
);
