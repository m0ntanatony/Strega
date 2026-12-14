"""The lab's own collaborator: a listener the agents can call back to.

:mod:`lab_oob_server` is the listener; this is the host side that runs it as
a container on the project's lab network, under the alias
``oob.<project>.lab``, and reads back what it caught.

Why it exists: on a private lab network there is nothing outside to call, so
a blind bug has no witness. With this running, a payload pointed at
``http://oob.<project>.lab/<token>`` leaves a record the agent can read --
from inside the network at ``http://oob.<project>.lab:9001/`` and from the
web UI through :meth:`Oob.hits` -- which is what turns "the parameter is
probably fetched" into a proven finding.

The listener is deliberately boring: a stock python image, the server
mounted read-only, no published ports, no network but the lab's.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.interface.web.lab_deploy import network_name, run_command


if TYPE_CHECKING:
    import threading

logger = logging.getLogger(__name__)

IMAGE = "python:3.12-alpine"
#: The alias the agents are given, and the DNS suffix the listener claims.
ALIAS = "oob.{project}.lab"
NAME = "strixlab-oob-{project}"
SERVER = Path(__file__).with_name("lab_oob_server.py")
TIMEOUT = 180
MAX_HITS = 200


class Oob:
    """The out-of-band listener for a project's lab network."""

    def __init__(self, data_dir: Path, *, runner: Any = None, image: str = IMAGE) -> None:
        self.dir = data_dir / ".web" / "lab" / "oob"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.run = runner or run_command
        self.image = image

    def host(self, project_id: str) -> str:
        return ALIAS.format(project=project_id)

    def hits_dir(self, project_id: str) -> Path:
        return self.dir / project_id

    def running(self, project_id: str) -> bool:
        code, out = self.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", NAME.format(project=project_id)],
            30, None, None, None,
        )
        return code == 0 and out.strip().endswith("true")

    def start(self, project_id: str, *, cancel: threading.Event | None = None) -> str:
        """Bring the listener up on the project's lab network; return its host name."""
        name = NAME.format(project=project_id)
        hits = self.hits_dir(project_id)
        hits.mkdir(parents=True, exist_ok=True)
        if self.running(project_id):
            return self.host(project_id)
        self.run(["docker", "rm", "-f", name], 60, None, None, None)
        code, out = self.run(
            ["docker", "run", "-d", "--name", name,
             "--label", "strix.lab=1", "--label", f"strix.project={project_id}",
             "--restart", "unless-stopped",
             "--network", network_name(project_id),
             "--network-alias", self.host(project_id),
             "-v", f"{hits}:/hits",
             "-v", f"{SERVER}:/srv/oob.py:ro",
             "-e", "OOB_SUFFIX=lab",
             "--entrypoint", "python", self.image, "/srv/oob.py"],
            TIMEOUT, None, None, cancel,
        )  # fmt: skip
        if code != 0:
            logger.info("the lab's listener did not start: %s", out.strip()[-300:])
            return ""
        return self.host(project_id)

    def stop(self, project_id: str) -> None:
        self.run(["docker", "rm", "-f", NAME.format(project=project_id)], 60, None, None, None)

    def address(self, project_id: str) -> str:
        """The container's address on the lab network, for a DNS override."""
        code, out = self.run(
            ["docker", "inspect", "-f",
             "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
             NAME.format(project=project_id)],
            30, None, None, None,
        )  # fmt: skip
        return out.strip() if code == 0 else ""

    def hits(self, project_id: str, *, limit: int = MAX_HITS) -> list[dict[str, Any]]:
        """What the listener caught, newest last."""
        path = self.hits_dir(project_id) / "hits.jsonl"
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        found = []
        for line in lines[-limit:]:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict):
                found.append(entry)
        return found

    def clear(self, project_id: str) -> None:
        (self.hits_dir(project_id) / "hits.jsonl").unlink(missing_ok=True)

    def text(self, host: str) -> str:
        """How the agents are told to use it."""
        return (
            f"Out-of-band listener: http://{host}/ (also port 8080, and DNS for *.lab if the "
            "app's resolver points here). Anything the target fetches, resolves or connects to "
            "there is recorded. Use a unique token per candidate, e.g. "
            f"http://{host}/ssrf-<short-token>, and read your own callbacks back from inside "
            f"the network at http://{host}:9001/ (one JSON object per line). A blind SSRF, a "
            "blind XXE or an injected outbound request is proved by a hit here with your token "
            "in it -- quote the line in the finding. Nothing else on this network reaches the "
            "internet, so a hit can only have come from the target."
        )


__all__ = ["Oob"]
