// @ts-check
import { defineConfig } from "astro/config";
import yaml from "@rollup/plugin-yaml";
import { remarkReadingTime } from "./remark-reading-time.mjs";
import sectionize from "remark-sectionize";
import remarkToc from "remark-toc";
import * as compiler from "vue/compiler-sfc";
import { unified } from "@astrojs/markdown-remark";

import vue from "@astrojs/vue";
import tailwind from "@astrojs/tailwind";
import sitemap from "@astrojs/sitemap";

import mdx from "@astrojs/mdx";

import expressiveCode from "astro-expressive-code";

// https://astro.build/config
export default defineConfig({
  site: "https://samuzora.com",
  integrations: [
    vue({ compiler }),
    tailwind(),
    sitemap(),
    expressiveCode({
      themes: ["kanagawa-wave"],
      frames: {
        extractFileNameFromCode: false,
      },
    }),
    mdx(),
  ],

  server: {
    port: 4321,
    host: true,
  },
  devToolbar: {
    enabled: false,
  },

  markdown: {
    processor: unified({
      remarkPlugins: [remarkReadingTime, sectionize as any, remarkToc],
    }),
    syntaxHighlight: false,
    shikiConfig: {
      wrap: true,
    },
  },

  vite: {
    plugins: [yaml()],
  },
});
