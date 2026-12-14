import { existsSync, readdirSync, realpathSync, rmSync } from 'node:fs'
import { join, resolve, sep } from 'node:path'
import { defineConfig, type Plugin } from 'vite'
import vue from '@vitejs/plugin-vue'

// outDir doubles as the Go embed tree (//go:embed static) and holds the
// hand-maintained mark.svg at its root, so emptyOutDir must stay false. That
// lets old hashed outputs pile up under assets/ and bloat the embedded
// binary. This plugin removes stale Vite-generated hashed JS/CSS from
// outDir/assets only, after the production build has written its outputs.
// It never touches mark.svg, outDir root files, or files it does not
// recognize, and it never follows symlinks out of the assets directory.
const STALE_HASHED_ASSET = /-[A-Za-z0-9_-]{8}\.(?:js|css|mjs|cjs)$/

function cleanStaleBuildAssets(): Plugin {
  let assetsRoot = ''
  return {
    name: 'nexus-clean-stale-build-assets',
    apply: 'build',
    configResolved(config) {
      assetsRoot = join(resolve(config.root, config.build.outDir), 'assets')
    },
    writeBundle(_options, bundle) {
      try {
        // Names Vite just wrote (relative to outDir) protect the current
        // outputs, including watch-mode rebuilds.
        const written = new Set(
          Object.keys(bundle).filter((name) => name.startsWith('assets/')),
        )
        // Missing assets dir (e.g. Docker ui stage) is a no-op.
        if (!existsSync(assetsRoot)) return
        removeStaleAssets(assetsRoot, '', realpathSync(assetsRoot), written)
      } catch (err) {
        this.warn(`stale build-asset cleanup skipped: ${String(err)}`)
      }
    },
  }
}

function removeStaleAssets(dir: string, relPrefix: string, realAssets: string, written: Set<string>): void {
  let entries
  try {
    entries = readdirSync(dir, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    // Never follow or delete symlinks: one could point outside outDir.
    if (entry.isSymbolicLink()) continue
    const rel = relPrefix + entry.name
    if (entry.isDirectory()) {
      removeStaleAssets(join(dir, entry.name), rel + '/', realAssets, written)
      continue
    }
    if (!entry.isFile()) continue
    if (written.has(`assets/${rel}`)) continue
    // Files without Vite's hashed-name shape are unrecognized and kept.
    if (!STALE_HASHED_ASSET.test(entry.name)) continue
    const abs = join(dir, entry.name)
    try {
      // Containment check against the real assets path so no deletion can
      // escape outDir/assets (symlink races, case folds, mounted paths).
      if (!realpathSync(abs).startsWith(realAssets + sep)) continue
      rmSync(abs)
    } catch {
      // Leave files that cannot be inspected or removed in place.
    }
  }
}

export default defineConfig({
  plugins: [vue(), cleanStaleBuildAssets()],
  build: {
    outDir: '../cmd/nexus/static',
    emptyOutDir: false,
    cssCodeSplit: false,
    // Go embed excludes basenames starting with '_' (including Vue's helper).
    rolldownOptions: { output: { chunkFileNames: 'assets/chunk-[name]-[hash].js' } },
  },
  server: {
    proxy: {
      '/mark.svg': 'http://127.0.0.1:8080',
      '/api': 'http://127.0.0.1:8080',
      '/healthz': 'http://127.0.0.1:8080',
    },
  },
})
