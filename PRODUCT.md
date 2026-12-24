# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

delegated: hand-written static HTML, CSS and minimal JavaScript in `site/`, deployed by a dedicated GitHub Actions workflow with `actions/deploy-pages`. No Node toolchain, no changes to the existing Rust CI or release workflows, and no generated files committed to a `gh-pages` branch.

## Users

English-speaking developers, security practitioners and system administrators who discover rshc through GitHub or search. They want to choose the appropriate mode, understand its security limits, find installation commands and reach the official source or releases.

## Product Purpose

Present rshc's modern data-protection workflow and its separate historical shell-compiler compatibility without conflating them. The primary action is an Installation section with accurate, copyable commands; GitHub and releases are secondary paths. Success means a visitor can choose the right mode and understand what it does and does not guarantee. Creative demonstrations may be used only when clearly labeled as synthetic and grounded in repository facts.

## Positioning

rshc is a Rust project with a modern, independent data mode powered by `pqbox` for file encryption, signatures, verification and TAR archives, plus separate historical SHC-compatible classic and native compiler modes. The separation between data protection and executable compilation is the central product truth.

## Operating Context

Visitors arrive from GitHub, search engines or direct links, on desktop or mobile. They compare modes, copy installation and usage commands, read security limitations and follow official documentation. The site has no account, cookies, analytics or third-party runtime requests. Content is English.

## Capabilities and Constraints

- Public URL: `https://rshc.maxgfr.fr/`; canonical repository: `https://github.com/maxgfr/rshc`.
- Use a dedicated Pages workflow. Do not edit Rust source, existing CI workflows or release workflows for this task. Use non-releasing commits such as `chore(site):`; the existing release workflow requires a successful CI run for release commits.
- Modern data mode delegates cryptography to the official `pqbox` CLI and does not execute decrypted file contents. `pack` creates an unencrypted TAR archive.
- Classic and native historical compiler modes are not post-quantum. Without password protection, the historical artifact contains the decryption key; describe historical compilation as obfuscation, not confidentiality or DRM. Do not condense, hide or visually minimize these limits.
- The Homebrew formula does not declare a `pqbox-cli` dependency. Modern cryptography instructions must include the separately documented `cargo install pqbox-cli --version '=1.3.0' --locked` command.
- Release `v1.7.2` currently has six binary assets and no signed manifest assets. Release authentication is optional; releases are unsigned unless both required maintainer key settings are configured. Do not claim current releases are signed.
- Do not claim audits, FIPS validation, adoption, speed or security guarantees without evidence. Do not invent testimonials, ratings, logos, screenshots or capabilities. Label illustrative demonstrations synthetic.
- Required SEO: unique titles/descriptions, canonical URLs, Open Graph/Twitter metadata, robots.txt, sitemap.xml, truthful structured data, semantic HTML and content crawlable without JavaScript.
- Required performance: static first render, minimal JavaScript, local assets and no render-blocking third parties.

## Brand Commitments

Use the name **rshc** and link to the canonical repository and `pqbox` where relevant. No existing logo or marketing imagery is available. The site must feel clearly different from BrutiFi. Creative execution is delegated; mode distinctions and security limitations are binding.

## Evidence on Hand

`README.md`, `AGENTS.md`, `SECURITY.md`, `Cargo.toml`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.releaserc`, verified GitHub releases, and `maxgfr/homebrew-tap` `Formula/rshc.rb`. No marketing images, customer evidence, testimonials or published benchmark dataset are available.

## Product Principles

1. Truth before spectacle: claims and limits trace to repository evidence.
2. Make the separation between modern data mode and historical compiler modes immediately visible.
3. Give visitors one obvious official next step and copyable, accurate commands.
4. Keep the page useful without JavaScript and fast on mobile.
5. Preserve the existing Rust and release systems unchanged.

## Accessibility & Inclusion

Target WCAG 2.2 AA practices: semantic landmarks, keyboard operation, visible focus, sufficient contrast, reduced-motion support and narrow-screen reflow. This is a target, not a certification claim.
