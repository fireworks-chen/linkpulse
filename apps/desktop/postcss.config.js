import autoprefixer from "autoprefixer";
import postcss from "postcss";
import tailwindcss from "tailwindcss";

const twProcessor = postcss([tailwindcss(), autoprefixer()]);

/**
 * - Skips Tailwind v3 PostCSS on precompiled Tailwind v4 CSS (`darwin-ui.css`)
 *   and native layered CSS (`base.css`).
 * - Clones `root` before invoking Tailwind v3 (PostCSS mutates in-place), then
 *   wraps generated output in native CSS `@layer utilities` so it coexists cleanly
 *   with `@pikoloo/darwin-ui`'s `@layer theme, base, components, utilities`.
 * - Neutralizes Tailwind v4's individual `translate` / `rotate` / `scale` CSS
 *   properties whenever Tailwind v3 emits matching `transform:` rules, so shared
 *   utility classes like `-translate-x-1/2` never double-compose.
 */
const layeredTailwindV3 = {
  postcssPlugin: "tailwindcss-v3-layered-interop",
  async Once(root, { result }) {
    const from = (result.opts.from ?? "").replace(/\\/g, "/");
    if (from.includes("darwin-ui") || from.endsWith("/base.css")) {
      return;
    }
    const processed = await twProcessor.process(root.clone(), {
      from: result.opts.from,
      to: result.opts.to,
      map: false,
    });
    for (const msg of processed.messages) {
      result.messages.push(msg);
    }
    processed.root.walkRules((rule) => {
      let hasTranslate = false;
      let hasRotate = false;
      let hasScale = false;
      rule.walkDecls((decl) => {
        if (decl.prop === "--tw-translate-x" || decl.prop === "--tw-translate-y") {
          hasTranslate = true;
        } else if (decl.prop === "--tw-rotate") {
          hasRotate = true;
        } else if (decl.prop === "--tw-scale-x" || decl.prop === "--tw-scale-y") {
          hasScale = true;
        }
      });
      if (hasTranslate) rule.append({ prop: "translate", value: "none" });
      if (hasRotate) rule.append({ prop: "rotate", value: "none" });
      if (hasScale) rule.append({ prop: "scale", value: "none" });
    });

    const utilitiesLayer = postcss.atRule({
      name: "layer",
      params: "utilities",
    });
    utilitiesLayer.append(...processed.root.nodes);
    root.removeAll();
    root.append(utilitiesLayer);
  },
};

export default {
  plugins: [layeredTailwindV3],
};
