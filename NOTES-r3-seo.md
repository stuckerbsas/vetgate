# r3 SEO: notes (branch r3-seo, base 856ce04 + seo-623 v1)

Spec: `wt-r3-specs/seo.md` (12 kinds + clean traps). Measured with `--focus all,seo`: an SEO_* finding within +-3 lines
of the problem line; a clean case fails on ANY SEO_* finding.

Own fixtures: `fixtures/seo_projects/<case>/` (mini-projects, `EXPECT` = `clean` or `relpath:line`), scored by
`tests/seo_cases.py` (copies each case to a temp dir and scans it through the CLI). Written from the spec before
looking at what the code does with them. Names: `kN_*` = bad case of kind N, `c*` = clean trap.

## Gaps found in v1 (before any change)
- Reach: `.ejs` belongs to no pack; `.blade.php` returns before any SEO call. Two of the four case stacks are never read.
- `DYN_HEAD_RE` bails on every head with `<%`, `@yield`, `RenderSection`, `@stack`, includes: every EJS page and almost
  every layout is skipped for title / description / OG / viewport.
- Public page = path under public/ views/ pages/...; root `index.html` (Vite) and a lone file are never public.
- Project absence rules (robots, sitemap, llms.txt, favicon) fire on every mini-project with a public page: any clean
  case without those files is a false alarm. SEO_NO_LLMS_TXT is not one of the 12 kinds.
- Plain `http://` counted as a local canonical (not in the spec). Title > 60 / description > 160 are "long", the spec
  says "far too long" / "extremely long". Empty and placeholder titles ("Document", "Vite + React") not caught.
- IMG rules fire on decorative images (alt="" / role=presentation) and CSS-sized images.
- noindex: only literal tags; X-Robots-Tag headers in code not seen; conditionals (staging) not seen; admin layouts
  only by file name.
- Canonical built in code (controller / route) not seen.

## Plan per kind
1. Title: project render model (layout + child + partials + sections/stacks/pushes). Missing after resolution -> head
   line of the layout/page; child-specific (siblings fill the slot, this child does not) -> child line 1. Empty title,
   placeholder title (Document, Untitled, Vite App, React App, "Vite + X"), > 70 chars literal.
2. Description: same model; missing, empty `content=""`, > 200 chars literal (also in a child `@section('description', ..)`).
3. OpenGraph: no og:* nor twitter:* anywhere in the rendered head of a public page -> layout head (+ article child).
4. Canonical: localhost / 127.x / private IPs / *.local / *.test / dev / staging hosts; literal tags and string values
   assigned to a canonical-named variable in .cs/.js/.ts/.php. Skip dev-only branches (`<environment include=
   "Development">`, IsDevelopment, NODE_ENV ternary, app()->environment('local')). Drop the plain-http rule.
5. noindex: literal tag outside a template conditional on a public page/layout; layout audience from its consumers
   (all private -> fine). Path words for intentional noindex: thank-you, search, results, 404/500/error, preview,
   staging, login/account/admin/dashboard. X-Robots-Tag noindex set in code outside an env conditional.
6. robots: `Disallow: /` for * in a robots file (not in a staging/private dir / commented as staging) or in a
   robots route in code (outside an env conditional). Absence: gated (see open question).
7. sitemap: robots without `Sitemap:` line (existing). Absence: gated.
8. Images: skip decorative (alt="" + role=presentation / aria-hidden), icons, CSS-sized class (project CSS sets
   width/height or aspect-ratio for the class), Tailwind size classes; legacy format with a justifying comment.
9. h1: per rendered page (layout h1 outside sectioning + view h1 + included partial h1); skip if/else branches and h1s
   each inside its own article/section.
10. lang on the `<html>` line; viewport in the rendered head (partials resolved). Private pages too.
11. SPA entry: root index.html with a mount node + module script (or vite in package.json) -> public; library demo
   (package.json main/exports/files, build.lib) not; head-management/prerender deps (vite-ssg, vike, react-helmet,
   @unhead, react-snap) -> silent.
12. favicon: absence gated like robots/sitemap.

## Own fixtures: v1 vs r3
126 mini-projects in `fixtures/seo_projects/` (batch 1: 81 written from the spec before coding; batch 2: 44 other
idioms written afterwards, adversarial to the model; +1 Razor partials / view components trap). Same score with every
file converted to CRLF (templates are normalised). Scored like the benchmark (+-3 lines, any SEO_* in a clean case
fails).

| | bad detected | clean quiet |
|---|---|---|
| v1 (batch 1 only) | 19/44 (several only by a stray SEO_NO_LLMS_TXT on the layout line) | 20/37 |
| r3 batch 1 | 44/44 | 37/37 |
| r3 batch 2 (first run) | 40/44 | 52/56 -> fixed: API-only headers, admin route header, intranet robots, tag-helper head |
| r3 all | 68/68 | 58/58 |

Caveat: I wrote both the cases and the model, so these numbers are an upper bound, not a measurement.

## What changed (per kind)
- Reach: `.ejs` joins the html pack (SEO only, markup rules stay off so non-SEO output is unchanged); Blade gets
  `seo` (php pack FOCUSES + blade branch). On a full scan the packs return nothing for SEO and `_seo_checks` judges
  every template together (`seo.project_findings`); --diff / hooks / fixtures keep a per-file (lone) model.
- Render model `vetgate/seo_site.py`: Razor (_ViewStart, Layout =, @section, RenderSection, <partial>, PartialAsync,
  [Authorize] controllers / PageModels), Blade (@extends, @yield with default, @section inline / block, @push / @stack,
  @include, <x-component> layouts + x-slot), EJS (include of a head partial), Jinja-style ({% extends %} / block).
  Unresolvable head content (raw output, helpers, tag helpers / custom elements, unknown components, a slot with no
  child in sight, a head partial nobody includes) silences absence checks.
- 1 title: missing / empty / placeholder (Document, Vite App, React App, Vite + X...) / > 70 chars; child-specific
  (siblings fill the slot, this view does not; Razor view never sets ViewData["Title"]) -> the view's first line.
- 2 description: missing / empty / > 200 chars, also from a child @section value (reported on the child line).
- 3 OpenGraph: no og:* / twitter:* at all, or no og:image; on the layout head (or the view if only it lacks the section).
- 4 canonical: localhost, 127/10/192.168/172.16-31, *.local/.test/.internal, dev / staging / preview / qa hosts (plain
  http:// no longer counts); also hreflang alternates; in code: a string on a `canonical` line, or a local base-URL
  constant a canonical is built from; dev branches (<environment include="Development">, NODE_ENV / env ternaries,
  IsDevelopment, app()->environment('local')) are fine.
- 5 noindex: judged on the rendered page: layout shared with a public view -> flagged at the tag; admin / login /
  account / dashboard / [Authorize] / thank-you / search / error / preview / staging pages and any conditional -> fine.
  X-Robots-Tag noindex in code outside a conditional / private route / API-only project.
- 6 robots: Disallow: / in robots.txt (not in a staging / private folder, not commented as staging) or in a
  /robots.txt route in code (outside a conditional); only when the project has a public page.
- 7 sitemap: robots without Sitemap: line (kept). Absence: see policy.
- 8 images: decorative (alt="", role=presentation, aria-hidden), icons / sprites / dividers, CSS-sized classes (project
  CSS or <style>), Tailwind w-+h- / size- / aspect-, an own-line comment justifying the legacy format -> fine.
- 9 h1: across layout + view + partials; else-branches (Blade / Razor / EJS / Jinja / Vue) and repeated
  <article>/<section> h1s are fine; one extra sectioned h1 (hero / promo) still counts.
- 10 lang on the <html> line, viewport on the rendered head; private pages too.
- 11 SPA entry: index.html + mount node + module script (or a package.json next to it, CRA public/index.html too) is a
  public page unless the package is a library (main/exports/files, build.lib) or private-sounding (admin / portal /
  dashboard in name or title); head managers / prerenderers (react-helmet, @unhead, vite-ssg, vike, react-snap...)
  silence it. Lone-file scans now judge the file (rel path = folder + name).
- 12 favicon: absence policy.
- Not site pages: docs/, examples/, demos/, mockups/, reports/, tests/, *report*.html, generated build output
  (SvelteKit _app/immutable, Next, Gatsby, generator meta), e-mail templates, WebForms (.aspx/.master: v1 never
  looked at them either).

## Absence policy (robots / sitemap / favicon missing)
These fire only when the project already ships robots.txt or a sitemap and has a public page (a curated site missing
one piece). A bare project with neither stays silent: no problem line to point at, the host / CDN may serve them, and
every clean mini-project without those files would be a false alarm. SEO_NO_LLMS_TXT is not one of the 12 kinds: opt-in
with VETGATE_SEO_LLMS=1. Cost: a bad case "public site with no robots.txt at all" is missed.

## Real-repo noise (`--focus seo`, v1 -> r3)
- wt-bench-apps: 45 -> 41. Gone: SvelteKit build output (dvws-node public/index.html), NO_LLMS_TXT, error-template
  description / OG, WebForms. New: Angular component with two h1 (juice-shop delivery-method), vulnerable-node EJS layout
  (no description / OG: true), EJS product images without size (true). Rest unchanged (juice-shop component images).
- Kryoss (KryossPortal, webpage, mockups, Reports, brand, docs, specs): 0 -> 0. Portal index.html is an SPA titled
  "Security Portal" (private). KryossApi share-link X-Robots-Tag noindex is skipped (share-link path, no public page).
  The full-Kryoss scan did not finish in 25 min on the shared machine; the per-folder scans above replace it.
- Non-SEO findings on wt-bench-apps with `--focus all`: identical to v1 (1061 = 1061); 17 more files scanned (.ejs).
- Ghost / bitwarden checkouts: not present on this machine.

## Questions for advisor
- Absence policy above (gated): accepted the miss of "no robots.txt at all" to keep clean cases silent.
- Title/OG missing in a layout: reported on the layout <head> line (or on the view's first line when only that view
  lacks the slot). If the benchmark marks the article view instead of the layout, those cases are missed.
