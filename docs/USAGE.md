# Using Vulnix day to day

`vulnix` is installed as a global command. Run it **from inside the project you want to check**; with no path
it scans the current directory. Scan history and the intelligence cache live in one place for all projects
(`~/.local/share/vulnix`, or `%LOCALAPPDATA%\vulnix` on Windows); reports are written into the project.

## Once per machine

```bash
uv tool install --editable /path/to/Vulnix   # puts `vulnix` on PATH (~/.local/bin)
vulnix --install-completion                              # optional: tab completion for your shell
vulnix intel update                                      # download vulnerability intelligence
vulnix doctor                                            # check that everything is in place
```

Optional, for faster online lookups: `export NVD_API_KEY=…` and `export GITHUB_TOKEN=…` in your shell profile.

## Once per project

```bash
cd ~/projects/my-app
vulnix init            # writes vulnix.yaml and ignores vulnix-reports/ in Git
```

Edit `vulnix.yaml` to exclude folders, silence rules, or list hosts you are authorized to scan.

## Everyday commands

| Where you are | Command | What it does |
|---|---|---|
| project root | `vulnix scan all` | everything that applies: code, dependencies, secrets, Docker/K8s/Terraform, NGINX/Apache configs |
| project root | `vulnix report` | HTML report of the latest scan in `vulnix-reports/` |
| project root | `vulnix scan dependencies` | vulnerable packages only |
| project root | `vulnix scan secrets` | hard-coded credentials only |
| `frontend/` | `vulnix scan frontend` | frontend code and packages |
| `backend/` | `vulnix scan backend` | backend code and packages |
| folder with Dockerfiles / manifests | `vulnix scan infra` | container and infrastructure configuration |
| anywhere | `vulnix scan server --config /etc/nginx` | NGINX or Apache configuration files |
| anywhere | `vulnix scan live https://staging.example.com` | a running site you are authorized to test |
| anywhere | `vulnix scan live http://localhost:3000 --allow-private` | your local dev server |
| a server you own | `vulnix scan server --local` | read-only audit of that machine |
| anywhere | `vulnix intel cve CVE-2021-44228` | everything known about one CVE |
| anywhere | `vulnix intel exploits nginx` | offline exploit-metadata search |

Combine source and live in one run: `vulnix scan all --url https://staging.example.com`.

## Useful options

`-o report.html` (format follows the extension: `.html`, `.json`, `.md`, `.sarif`) · `--severity HIGH` ·
`--exclude "docs/*"` · `--no-network` · `--fail-on never|LOW|MEDIUM|HIGH|CRITICAL` · `-q` / `-v` ·
`vulnix --profile quick scan all` · `vulnix report --list` · `vulnix report --run 3 --format sarif -o scan.sarif`.

## In CI

```bash
vulnix --profile ci scan all --fail-on HIGH -o vulnix.sarif -q
```

Exit code `0` passes the build, `1` means findings at or above `--fail-on`, `3` means the scan itself failed.

## Keeping it current

`vulnix intel update` once a week is enough; scans also look up the packages they meet. `vulnix intel status`
shows when each source was last synchronized.
