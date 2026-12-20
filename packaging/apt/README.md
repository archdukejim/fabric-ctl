# packaging/apt

fabric's signed apt repository on GitHub Pages (manual 1.3.1.2, decisions 2.1.1.2 and 2.1.3.7), built by `.github/workflows/package.yml`.

| File | What |
|---|---|
| `distributions` | The suites' names and fields: `stable` (every released package from 0.8.0) and `testing` (a release candidate's), `amd64 arm64`, component `main` |
| `fetch-releases.sh` | Download the `.deb` of every full release from 0.8.0; stops when one is missing, so no release leaves the repository unseen |
| `build-repo.sh` | Build the signed repository from those files (and a candidate's) with `apt-ftparchive`: only `dists/`, `pool/`, `public.key` and an `index.html` (how to add it, the key's fingerprint) are written out |
