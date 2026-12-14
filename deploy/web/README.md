# Strix web UI: install and setup

A permanent web panel for Strix: launch and steer scans, triage findings, and
run the research lab (0-days and 1-days in open-source projects). It runs as one
Docker container next to the scan sandboxes.

## Quick start

```bash
git clone <this repository> strix-web && cd strix-web
bash deploy/web/install.sh
```

The script checks Docker, writes `deploy/web/.env` with a random password and
the data folder `~/strix-web-data`, builds the image, starts the container and
waits until it answers. It then prints the address, user and password.

Then sign in, go to **Settings → General** and set the model and its API key.
Start with **New scan**, or open the **Research lab**.

To choose the first-run settings, put them in front of the command:

```bash
STRIX_DATA_DIR=/opt/strix-web/data STRIX_WEB_PORT=8420 bash deploy/web/install.sh
```

Running `install.sh` again keeps `.env` and only rebuilds and restarts.

## Requirements

- **Linux:** Docker Engine 24 or later with the Compose plugin (`docker compose version`).
- **macOS:** Docker Desktop.
  - The container uses host networking, so turn that on in Docker Desktop's
    settings (version 4.34 or later).
  - Apple Silicon works for scans and Linux lab apps.
  - It can't run Windows lab targets.
- **Disk:**
  - About 10 GB for the images.
  - Room for lab clones and deployments: the lab refuses to clone or deploy
    below `STRIX_LAB_MIN_FREE_GB`, 5 GB by default.
- **Model:** an API key for a supported model, or a local OpenAI-compatible
  endpoint.

## Reaching it from another machine

By default the panel listens on `127.0.0.1` only. Use one of these:

- **SSH tunnel** (simplest):
  1. On your machine, run `ssh -L 8420:127.0.0.1:8420 user@server`.
  2. Open <http://127.0.0.1:8420>.
- **Reverse proxy with TLS:** run the proxy on the same server and set these in
  `.env`, then run `install.sh` again:

  ```
  STRIX_WEB_SECURE_COOKIES=1
  STRIX_WEB_TRUST_PROXY=1
  ```

  A Caddy example:

  ```
  strix.example.com {
      reverse_proxy 127.0.0.1:8420
  }
  ```

- **`STRIX_WEB_HOST=0.0.0.0`:** listens on every interface. Only behind a
  firewall you control: the panel can start scans against any target.

## Configuration

Everything is in `deploy/web/.env`. Every option is listed, with comments, in
[`.env.example`](.env.example).

| Setting | What it does |
| --- | --- |
| `STRIX_DATA_DIR` | Runs, logs, settings, lab clones. Mounted at the same path inside the container. Back this folder up. |
| `STRIX_WEB_PASSWORD` / `STRIX_WEB_PASSWORD_HASH` | The login. Generate a hash with `docker run --rm -i strix-web strix web --hash-password`. |
| `STRIX_LLM`, `LLM_API_KEY` | Optional. They override what you save in **Settings → General**. |
| `LLM_MAX_OUTPUT_TOKENS` | Most tokens one model reply may use, thinking included (also in Settings). Empty: the model's known limit, or 32000 for a model LiteLLM does not know on an `anthropic/` route. Lower it if your provider refuses the request. |
| `STRIX_TRAFFIC_MAX_MB` | Size limit for one scan's recorded traffic (default 1024). |
| `STRIX_LAB_*` | Lab limits: free-disk minimum, per-container memory and CPU, how long an app gets to start. |

**Settings, MCP servers and skills:** what you save in the UI (Settings →
General, MCP servers, Skills) is kept in the data folder, so it survives
rebuilds.

## Updating

- **From the UI:** go to Settings → Version → **Update now**. It pulls the
  newest commit into this checkout and rebuilds the container. If the
  repository is private, save a GitHub token on that page first.
- **By hand:** run `git pull`, then `bash deploy/web/install.sh`.

## Goals: keeping a scan going until it is actually done

A scan normally ends when its lead agent decides it is finished. **Goals**
(on the New scan form, one per line) change what "finished" means:

- The goals go to the lead agent with its instructions, so it works toward
  them from the start.
- Each time the scan process ends, the configured model reads the goals
  against what the scan filed — findings, coverage rows, the final summary —
  and marks a goal met only when it can cite a finding id or coverage entry
  that really exists. A goal cannot be closed by assertion.
- While a goal is open the **same run** is picked back up (never a new one,
  so findings stay together) with what is missing and what to try next. The
  agents keep everything they already know.
- It stops when every goal is met or waived, after the round limit (10 by
  default), when two rounds in a row file nothing new, or when you stop the
  scan — stopping puts the goals on hold rather than resuming.

The Goals panel on the run shows where it stands. **Waive** settles a goal
that cannot be met (the access it needs does not exist), **Continue** gives
it another stretch of rounds, and **Edit** changes the goals mid-run; a goal
already met keeps its verdict while its wording is unchanged.

Goals are a web-UI loop: the engine only ever sees them as instructions.

## Traffic and evidence

- **Traffic tab:** every request the agents send through the scan's proxy
  (Caido) is copied into the run folder while the scan runs, so it stays
  after the sandbox is gone. Filter by method, status or host, search URLs,
  headers and bodies, copy a request as curl, download the raw message.
- **Evidence:** "Evidence for…" on a request links it to a finding. Agents
  link the requests that prove a finding, and attach screenshots taken with
  the sandbox browser. On the issue page you can paste or drop your own
  screenshots. The PDF report includes both.

## Research lab

- **Projects:** Lab → **Add a project** takes a git URL. The lab clones it and
  runs the versions you pick on a private Docker network that only the scan's
  sandbox joins.
- **How the app runs** (project → Setup): the project's compose file, a
  published Docker image, **Set up with AI**, or source only.
- **Set up with AI** is for projects with no compose file or image that works.
  1. The model configured in Settings reads the README, the install docs and
     the build files, and writes a compose file that builds the chosen version
     from source.
  2. The lab deploys it in a `setup` slot. When the build fails, the app
     crashes, or nothing answers on the port, the model gets the logs, can read
     more files, and tries again: up to 5 times (`STRIX_LAB_AUTODEPLOY_ATTEMPTS`).
  3. Once the app answers, the compose file is saved with the project and used
     for every version, and scans are told the login it set up.

  You can give a hint, ask it to fix the current file after a new version
  broke it, or edit the file yourself and Save. The model only reads files and
  writes the compose file; it runs nothing itself. Its file goes through the
  same checks as a repository's compose file: no privileged containers, host
  network, Docker socket or mounts outside the repository. Text in the
  repository can try to steer the model, and those checks are what limit the
  result.
- **Lab hosts:** to run apps on another Linux machine with Docker, open Lab →
  **Lab hosts** → **Add a host**.
  1. Run the commands shown there on the machine. They create a `strixlab`
     user in the `docker` group and install two keys: the lab's key, and a
     tunnel-only key for its relays.
  2. Confirm the host key fingerprints.
  3. In a project's Setup, pick the host under **Run on**.

  Scans keep running here and reach the app at the same private URL.

## Troubleshooting

- **Panel logs:** `docker logs -f strix-web`.
- **Why each scan stopped:** `sh deploy/web/why-stopped.sh "$STRIX_DATA_DIR"`.
- **A scan's own output:** open the scan, then **Log**.
- **Lab deployments:** open the project, then **Setup → Deployments → Log**.
  Failed deployments show the app's logs there.
- **Containers left behind by an interrupted scan:**
  `docker ps -a --filter label=strix-run-id`.

## Uninstall

```bash
docker compose -f deploy/web/docker-compose.yml down
docker image rm strix-web:latest
```

The data folder (`STRIX_DATA_DIR`) is left alone. Delete it yourself if you
no longer need the runs.
