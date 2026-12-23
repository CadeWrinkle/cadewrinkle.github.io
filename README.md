# Cade Wrinkle — Cybersecurity Portfolio

This is a complete, standalone GitHub Pages website. All code and artwork required to run it are included in these files. No package manager, build command, API key, external JavaScript library, hosting service, or backend is required.

## File structure

```
/
├── index.html     # Website content and layout
├── styles.css     # Responsive dark cyber design
├── app.js         # Digital globe, project artwork and analyst lab
├── .nojekyll     # Use GitHub Pages as a plain static site
└── README.md     # Setup and editing instructions
```

Keep `index.html`, `styles.css` and `app.js` together in the same directory. The favicon is embedded in the HTML. The animated globe, graphic cards, scenarios and synthetic evidence are embedded in the JavaScript.

## Preview before publishing

Double-click `index.html` (or open it in a browser). All eight scenarios and 25 questions are self-contained. The OSINT fundamentals exercise uses fictional public records to teach source corroboration and uncertainty. The Threat Exposure Fusion demonstration uses a deterministic correlation engine to compare three fictional external reports (emerging vulnerability, dark-web/breach exposure and threat indicator) against internal sample assets, identities and DNS records. It performs real matching logic locally, but neither retrieves live feeds nor connects with an organization. Answers and progress stay in the current browser when local storage is available. Practice data is fictional and is not connected to live security systems.

## Deploy from a blank repository

1. On GitHub, create or use the repository named `cadewrinkle.github.io` under the `CadeWrinkle` account.
2. Add all five files in this folder directly to the repository root, preserving their names. If you are uploading via GitHub's web interface, ensure the hidden `.nojekyll` file is included. In Finder, Command-Shift-Period toggles hidden files.
3. Commit the files to your intended publishing branch, such as `main`.
4. In the repository, open **Settings → Pages**. Choose **Deploy from a branch**, select the publishing branch (e.g., `main`) and the **/ (root)** folder, then save.
5. After the deployment succeeds, visit https://cadewrinkle.github.io/ and test the site.

If you already have a GitHub Pages site, use a backup/review branch before replacing your existing homepage. Do not remove unrelated repository files without reviewing them. The deployment configuration above assumes that you want to publish this standalone project from the root of a branch, rather than from a GitHub Actions workflow.

Official GitHub documentation: https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site

## Customize

- Update your professional content, links, and headings in `index.html`.
- Change colors, typography, layout, breakpoints and other appearance settings in `styles.css`.
- Edit the `lessons` array in `app.js` to add or revise the investigations. Every question contains its answer and explanation; all evidence records are synthetic.
- The globe and project illustrations are procedural canvas graphics. No external images need to be maintained. The subtle entrance effects and interaction transitions honor the browser’s reduced-motion preference.

## Validation

Simulated DOM regression checks passed for the eight scenarios and 25 decisions, progress and reset, existing lab filters, all three threat-correlation types, inclusive numeric version matching, different-product rejection, missing version uncertainty, the correlation-run answer gate, record inspection, and report switching; the new OSINT case also passed checks for official website, DNS, certificate, and registration record filters and evidence inspection. Static HTML and asset-link checks passed. The new demo uses fictional data and cannot establish actual exposure or compromise. The revision has not yet been visually checked in a real browser in this environment or published. Review on desktop and mobile before deploying.
