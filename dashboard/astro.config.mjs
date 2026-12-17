import starlight from '@astrojs/starlight'
import { defineConfig } from 'astro/config'

export default defineConfig({
  site: 'https://vibeswe.github.io',
  base: '/rustkube',
  trailingSlash: 'always',
  integrations: [
    starlight({
      title: 'RustKube',
      disable404Route: true,
      description: 'Run and operate a Kubernetes-compatible control plane and node runtime in Rust.',
      components: { Header: './src/components/Header.astro' },
      customCss: ['./src/styles/site.css'],
      editLink: { baseUrl: 'https://github.com/VibeSWE/rustkube/edit/main/dashboard/' },
      sidebar: [
        {
          label: 'Getting started',
          items: [
            { slug: 'docs', label: 'Overview' },
            'docs/requirements',
            'docs/quickstart',
          ],
        },
        {
          label: 'Operating a cluster',
          items: ['docs/operations', 'docs/recovery'],
        },
      ],
      expressiveCode: {
        themes: ['github-dark', 'github-light'],
        defaultProps: { wrap: true, frame: 'none' },
        shiki: { langAlias: { promql: 'text' } },
        styleOverrides: {
          borderRadius: 'var(--radius-md)',
          borderColor: 'var(--border-subtle)',
          codeFontFamily: 'var(--font-mono)',
          frames: { shadowColor: 'transparent' },
        },
      },
    }),
  ],
})
