# Safe GitHub publishing checklist

The project initially has no Git repository. Publish reviewed project source and documentation, not live firewall state.

## 1. Prepare clean configuration examples

The application reads `config/config.yaml` and `config/rules.yaml`. These real, machine-specific files are ignored. This documentation package includes generic `config/config.example.yaml` and `config/rules.example.yaml` based on the existing YAML schema; review the examples before committing. Do not overwrite the examples with unreviewed local configuration.

Keep monitor mode and dry-run. When adapting the examples, remove machine-specific adapter names, device identifiers, private network details, user-specific IP addresses and any credentials. Keep suitable protected networks and configure additional lab protections locally. Remove private comments or paths. Use documentation IP addresses for concrete example addresses.

No default admin password should be published. Fresh-clone users must provision their own local account with the project's supported procedure. Confirm that installation instructions describe the actual provisioning procedure before calling the repository clean-install ready.

## 2. Exclude private runtime artifacts

The supplied `.gitignore` excludes environments, caches, dependencies, raw/processed captures, all runtime databases, logs, backups, local config, reports, model files and common key/credential formats.

This is a **source-first** release. It does not include trained bundles, the local labeled dataset, or private authentication state. If a later public demo requires reproducible training artifacts, publish only separately reviewed, authorized and suitably sanitized or synthetic materials. Do not publish live traffic by default.

Even with ignore files, inspect source code, tests, docs and staged files for hardcoded passwords, tokens, secrets, personal data and private IP/network information. A Git ignore file cannot sanitize text inside source files.

## 3. Initialize Git and preview the staged file list

From the project root:

```powershell
git init -b main
git status --short

git add --dry-run .
```

Check that the planned files include source, docs, dependency manifests, launcher and reviewed configuration examples only. If the preview contains unknown files or private material, stop and exclude them before staging.

One explicit staging option after reviewing the contents:

```powershell
git add README.md .gitignore requirements.txt pyproject.toml Start_IFW.cmd src backend frontend scripts tests docs config/config.example.yaml config/rules.example.yaml
git diff --cached --name-only
git diff --cached --stat
```

Review the root-level legacy utilities (such as `dashboard.py` and `simulate_attack.py`) before deciding whether they belong in the published repository. Add only files relevant to the release. Do not stage third-party code or traffic captures unless authorized.

Search the staged content locally for likely credentials and inspect any matches:

```powershell
git grep --cached -n -I -i -E 'password|passwd|secret|api[_-]?key|token|bearer'
```

Legitimate references in authentication source and documentation are expected. A keyword scan is not a complete secret scanner. Do not paste any actual secret into a chat, issue, or public report.

Verify that no sensitive paths are staged:

```powershell
git diff --cached --name-only |
  Select-String -Pattern '^(data|logs|models|backups|reports)/|(^|/)\.env($|\.)|\.db($|-)|\.pcap(ng)?$|\.joblib$|\.bak$|^config/(config|rules)\.yaml$'
```

The final command should return no matches for this source-only release, except a deliberately reviewed example such as .env.example.

## 4. Commit locally and push

Once the staged files are reviewed:

```powershell
git commit -m "Release Intelligent Firewall local prototype"
```

If Git asks for identity, set your own display name and appropriate email (prefer your GitHub no-reply email if you want to avoid publishing a personal address).

Create a new empty repository on GitHub, preferably **private for initial review**, with the name `intelligent-firewall`. Do not initialize it with another README to avoid unnecessary initial-history differences. Copy its HTTPS remote URL from your own repository. Example:

```powershell
git remote add origin https://github.com/YOUR_USERNAME/intelligent-firewall.git
git push -u origin main
```

Use the normal Git credential-manager or browser sign-in flow. Do not embed credentials in the URL or commit them. Open the repository afterward and inspect its visible files. Make it public only when you are satisfied with the contents and have the right to share them.

If secrets were accidentally committed, removing a file in a later commit is not sufficient; stop publishing, revoke the exposed secret and address the Git history before sharing the repo.

## 5. Portfolio finish

- Add a short repository description: Hybrid rule-based and ML firewall monitoring prototype with an authenticated React/FastAPI dashboard.
- Suggested topics: `cybersecurity`, `network-security`, `firewall`, `intrusion-detection`, `machine-learning`, `python`, `fastapi`, `react`.
- Add reviewed screenshots to a docs screenshots folder only after removing private IPs, tokens, usernames if desired, browser bookmarks, and unrelated desktop information.
- Do not add a license unless you have decided what permission to grant and have the rights to license the code; choose and add an appropriate license separately.
- Pin the reviewed repository on your GitHub profile and use the truthful resume wording in [RESUME.md](RESUME.md).
