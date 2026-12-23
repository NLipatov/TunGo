// @ts-check
// `@type` JSDoc annotations allow editor autocompletion and type checking
// (when paired with `@ts-check`).
// There are various equivalent ways to declare your Docusaurus config.
// See: https://docusaurus.io/docs/api/docusaurus-config

import {themes as prismThemes} from 'prism-react-renderer';

// This runs in Node.js - Don't use client-side code here (browser APIs, JSX...)

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: 'TunGo',
  tagline: 'Simple, Fast, Secure',
  favicon: 'img/favicon.ico',

  // Set the production url of your site here
  url: 'https://tungo.ethacore.com',
  // Set the /<baseUrl>/ pathname under which your site is served
  // For GitHub pages deployment, it is often '/<projectName>/'
  baseUrl: '/',
  // Match GitHub Pages directory URLs in links, canonical tags, and sitemaps.
  trailingSlash: true,

  // GitHub pages deployment config.
  // If you aren't using GitHub pages, you don't need these.
  organizationName: 'NLipatov', // Usually your GitHub org/user name.
  projectName: 'TunGo', // Usually your repo name.

  onBrokenLinks: 'throw',
  themes: ['@docusaurus/theme-mermaid'],
  // Mermaid's flowchart tooltips require D3's transition registration.
  clientModules: [require.resolve('d3-transition')],
  markdown: {
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: 'warn',
    },
  },

  // Even if you don't use internationalization, you can use this field to set
  // useful metadata like html lang. For example, if your site is Chinese, you
  // may want to replace "en" with "zh-Hans".
  i18n: {
    defaultLocale: 'en',
    locales: ['en', 'zh-Hans', 'es', 'ar', 'pt', 'id', 'fr', 'ja', 'ru', 'de'],
    localeConfigs: {
      en: { label: 'English', direction: 'ltr' },
      'zh-Hans': { label: '简体中文', direction: 'ltr' },
      es: { label: 'Español', direction: 'ltr' },
      ar: { label: 'العربية', direction: 'rtl' },
      pt: { label: 'Português', direction: 'ltr' },
      id: { label: 'Bahasa Indonesia', direction: 'ltr' },
      fr: { label: 'Français', direction: 'ltr' },
      ja: { label: '日本語', direction: 'ltr' },
      ru: { label: 'Русский', direction: 'ltr' },
      de: { label: 'Deutsch', direction: 'ltr' },
    },
  },

  presets: [
    [
      'classic',
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          sidebarPath: './sidebars.js',
          // Please change this to your repo.
          // Remove this to remove the "edit this page" links.
          editUrl:
            'https://github.com/NLipatov/TunGo/tree/main/docs/TunGo',
        },
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
      }),
    ],
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      mermaid: {
        options: {
          flowchart: {padding: 8, rankSpacing: 24},
        },
      },
      // Replace with your project's social card
      image: 'img/social-card.png',
      navbar: {
        title: 'TunGo',
        logo: {
          alt: 'TunGo Logo',
          src: 'img/logo.svg',
        },
        items: [
          {
            type: 'docSidebar',
            sidebarId: 'tutorialSidebar',
            position: 'left',
            label: 'Installation',
          },
          {
            type: 'localeDropdown',
            position: 'right',
          },
          {
            href: 'https://github.com/NLipatov/TunGo',
            label: 'GitHub',
            position: 'right',
          },
        ],
      },
      prism: {
        theme: prismThemes.github,
        darkTheme: prismThemes.dracula,
      },
    }),
};

export default config;
