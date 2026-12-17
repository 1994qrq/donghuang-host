# Bundled typefaces

All four are distributed under the SIL Open Font License 1.1; the full licence
texts are the `OFL-*.txt` files beside this note.

| File | Typeface | Used for |
|---|---|---|
| `serif-sc-600-common.woff2`, `serif-sc-600-rare.woff2` | Noto Serif SC SemiBold (GB2312 subset, split by frequency) | Headlines and titles |
| `cinzel.woff2` | Cinzel (basic Latin subset) | Large figures |
| `mono-400.woff2` | JetBrains Mono Regular (basic Latin subset) | Paths, addresses, code |

The wordmark 东皇钟 in `src/brand.tsx` is drawn from the outlines of
Ma Shan Zheng (also OFL 1.1); the font itself is not shipped.

The pre-generated WOFF2 subsets in this directory are build inputs. A normal
console build bundles these exact files and does not download external fonts.
