import { defineCollection } from 'astro:content'
import { glob } from 'astro/loaders'
import { docsSchema } from '@astrojs/starlight/schema'

// Keep docs/ in the generated slugs. The project root belongs to the CI dashboard.
export const collections = {
  docs: defineCollection({
    loader: glob({ pattern: 'docs/**/*.{md,mdx}' }),
    schema: docsSchema(),
  }),
}
