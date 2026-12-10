import { defineConfig } from 'vitepress'

// Docs site for Toamaisutaa, built from the markdown in this folder. Served at the domain root on
// Cloudflare Pages, so no `base` is needed. Build: `vitepress build` (output: .vitepress/dist).
export default defineConfig({
  title: 'Toamaisutaa',
  description: 'Authentication for ASP.NET Core: OIDC bearer validation, optional local password login, and its own EF Core migrations.',
  lastUpdated: true,
  cleanUrls: true,
  // README-style links elsewhere point at "docs/*.md"; inside the site links resolve fine, but keep
  // the build from failing on the odd absolute/anchor link.
  ignoreDeadLinks: true,
  // Absolute, because a link preview is rendered by a crawler that has no page to resolve a
  // relative path against.
  head: [
    ['link', { rel: 'icon', href: '/favicon.svg' }],
    ['meta', { property: 'og:image', content: 'https://docs.toamaisutaa.pianonic.ch/wordmark.png' }],
    ['meta', { property: 'og:url', content: 'https://docs.toamaisutaa.pianonic.ch/' }],
  ],
  sitemap: { hostname: 'https://docs.toamaisutaa.pianonic.ch' },
  themeConfig: {
    // One entry per sidebar section, so the bar stays readable as features land. The pages
    // themselves live in the sidebar and in the dropdown.
    nav: [
      { text: 'Getting started', link: '/getting-started' },
      { text: 'Storage', link: '/storage' },
      {
        text: 'Signing in',
        items: [
          { text: 'OIDC bearer validation', link: '/oidc' },
          { text: 'Local password login', link: '/password-login' },
          { text: 'Two-factor authentication', link: '/two-factor' },
          { text: 'Passkeys', link: '/passkeys' },
          { text: 'Sign in with another provider', link: '/external-login' },
          { text: 'Sign in with Apple', link: '/apple' },
          { text: 'Trusted devices', link: '/trusted-devices' },
          { text: 'Sessions', link: '/sessions' },
          { text: 'Audit events', link: '/audit-events' },
        ],
      },
      { text: 'From a SPA', link: '/spa' },
      { text: 'Metrics', link: '/metrics' },
    ],
    sidebar: [
      {
        text: 'Setup',
        collapsed: false,
        items: [
          { text: 'Getting started', link: '/getting-started' },
          { text: 'What is Toamaisutaa?', link: '/intro' },
          { text: 'Storage and migrations', link: '/storage' },
          { text: 'The current user', link: '/current-user' },
          { text: 'OpenAPI', link: '/openapi' },
        ],
      },
      {
        text: 'Signing in',
        collapsed: false,
        items: [
          { text: 'OIDC bearer validation', link: '/oidc' },
          {
            text: 'Local password login',
            link: '/password-login',
            collapsed: true,
            items: [
              { text: 'Signing local tokens', link: '/token-signing' },
              { text: 'Password hashing', link: '/password-hashing' },
              { text: 'Breached passwords', link: '/breached-passwords' },
              { text: 'Customizing local login', link: '/customizing-password-login' },
              { text: 'Provisioning accounts', link: '/provisioning-accounts' },
              { text: 'Email verification', link: '/email-verification' },
              { text: 'Magic-link sign-in', link: '/magic-link' },
            ],
          },
          { text: 'Two-factor authentication', link: '/two-factor' },
          { text: 'Passkeys', link: '/passkeys' },
          { text: 'Sign in with another provider', link: '/external-login' },
          { text: 'Sign in with Apple', link: '/apple' },
          { text: 'Trusted devices', link: '/trusted-devices' },
          { text: 'Sessions', link: '/sessions' },
          { text: 'Audit events', link: '/audit-events' },
        ],
      },
      {
        text: 'Building a client',
        collapsed: false,
        items: [
          { text: 'Using this from a SPA', link: '/spa' },
        ],
      },
      {
        text: 'Running it',
        collapsed: false,
        items: [
          { text: 'Metrics', link: '/metrics' },
        ],
      },
    ],
    socialLinks: [
      { icon: 'github', link: 'https://github.com/PianoNic/Toamaisutaa' },
    ],
    search: { provider: 'local' },
    editLink: {
      pattern: 'https://github.com/PianoNic/Toamaisutaa/edit/main/docs/:path',
      text: 'Edit this page on GitHub',
    },
    footer: {
      message: 'Made with care by PianoNic.',
      copyright: 'Toamaisutaa',
    },
  },
})
