import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";
import starlightVersions from "starlight-versions";
import tailwindcss from "@tailwindcss/vite";
import { sidebar } from "./src/navigation.mjs";
import rehypeWrapTables from "./src/plugins/rehype-wrap-tables.mjs";
import remarkRepoLinks from "./src/plugins/remark-repo-links.mjs";

export default defineConfig({
  site: "https://fibril.sh",
  // The unversioned docs at the site root are the current version (labeled
  // "Latest" in the version picker). Released versions are archived under their
  // own slug (e.g. /0.2/) by starlight-versions. These redirects keep the older
  // /latest/* URLs working after current docs moved to the root.
  redirects: {
    "/latest": "/",
    "/latest/[...slug]": "/[...slug]",
    "/development/config-design": "/development/config-policy/",
  },
  integrations: [
    starlight({
      title: "Fibril",
      description: "A lightweight message broker with durable queues and explicit delivery semantics.",
      components: { SiteTitle: "./src/components/SiteTitle.astro" },
      customCss: ["./src/styles/starlight.css"],
      favicon: "/brand/fibril-mark-48.png",
      head: [
        { tag: "link", attrs: { rel: "icon", type: "image/png", sizes: "16x16", href: "/brand/fibril-mark-16.png" } },
        { tag: "link", attrs: { rel: "icon", type: "image/png", sizes: "32x32", href: "/brand/fibril-mark-32.png" } },
        { tag: "link", attrs: { rel: "icon", type: "image/svg+xml", sizes: "any", href: "/brand/fibril-mark.svg" } },
      ],
      social: [
        { icon: "github", label: "GitHub", href: "https://github.com/Organically-Distributed/fibril" },
      ],
      plugins: [
        starlightVersions({
          versions: [{ slug: "0.4" }, { slug: "0.3" }, { slug: "0.2" }],
        }),
      ],
      sidebar,
    }),
  ],
  markdown: {
    // Stated because MDX pages do not get it otherwise. Astro leaves this
    // unset and lets its Markdown pipeline default to on, but the MDX
    // integration reads the unset value as off, and tables in .mdx pages
    // then render as running text.
    //
    // Astro 6 reports gfm and the plugin lists here as deprecated in favor
    // of `processor: unified({...})`. The installed @astrojs/mdx (5.x) reads
    // only these fields and ignores a processor, so moving to the new form
    // would take GFM and both plugins away from every .mdx page. Move them
    // together with the upgrade to an @astrojs/mdx that reads the processor.
    gfm: true,
    remarkPlugins: [remarkRepoLinks],
    rehypePlugins: [rehypeWrapTables],
  },
  vite: {
    plugins: [tailwindcss()],
  },
});
