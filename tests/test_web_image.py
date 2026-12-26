"""The web image's install step, which must never be cached half done.

vite's build runs native parts that npm installs as optional dependencies. When
the download of one of them fails, ``npm ci`` ends well and says nothing (npm
10.9.9 notes "failed optional dependency" at a verbosity the build never
shows). On a MacBook on arm64 that left out ``lightningcss-linux-arm64-gnu``:
the build failed a step later with ``Cannot find module
'../lightningcss.linux-arm64-gnu.node'``, and Docker reused the half-done
install on every later update, so each one failed the same way.

Reproduced on real Docker with the legacy builder the updater uses and a
lockfile whose ``lightningcss-linux-x64-gnu`` cannot be downloaded: ``npm ci``
added 211 packages, ``vite build`` failed with that message, and the second
build took the same layer from the cache. With the check in the install step,
the build fails there, names the package, and the second build installs again.

So ``deploy/web/check-ui-tools.mjs`` runs in the step that installs.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "deploy" / "web" / "Dockerfile"
CHECK = ROOT / "deploy" / "web" / "check-ui-tools.mjs"
FRONTEND = ROOT / "strix" / "interface" / "viewer" / "frontend"

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is required")

_MESSAGE = [
    "The UI build's native parts did not all install:",
    "npm leaves one out without a word when its download fails.",
    "Nothing was cached: run the update again.",
]

# What each tool says when its binary for this platform is missing (seen with
# the versions in package-lock.json).
_MISSING = {
    "lightningcss": (
        "Cannot find module '../lightningcss.linux-arm64-gnu.node'\n"
        "Require stack:\n- lightningcss/node/index.js"
    ),
    "@tailwindcss/oxide": (
        "Cannot find native binding. npm has a bug related to optional dependencies"
        " (https://github.com/npm/cli/issues/4828). Please try `npm i` again after"
        " removing both package-lock.json and node_modules directory."
    ),
    "rollup": (
        "Cannot find module @rollup/rollup-linux-arm64-gnu. npm has a bug related to"
        " optional dependencies (https://github.com/npm/cli/issues/4828). Please try"
        " `npm i` again after removing both package-lock.json and node_modules directory."
    ),
    "esbuild": ('The package "@esbuild/linux-arm64" could not be found, and is needed by esbuild.'),
}
# The two the check loads with import; the others with require.
_ESM = {"@tailwindcss/oxide", "rollup"}
# A stand-in for each that loads well.
_FINE = {
    "lightningcss": "module.exports = {};\n",
    "@tailwindcss/oxide": "export class Scanner {}\n",
    "rollup": "export default {};\n",
    "esbuild": "module.exports = { transformSync() { return {}; } };\n",
}


def _install_step() -> str:
    """The RUN line of the image that installs the UI's packages."""
    steps = [
        line
        for line in DOCKERFILE.read_text(encoding="utf-8").splitlines()
        if line.startswith("RUN ") and "npm ci" in line
    ]
    assert len(steps) == 1, steps
    return steps[0]


def _source(name: str, broken: bool) -> str:
    """A stand-in package: it loads well, or says what the real tool says without its binary."""
    if not broken:
        return _FINE[name]
    throws = f"throw new Error({json.dumps(_MISSING[name])});"
    if name == "esbuild":  # it loads well; its first work is what fails
        return f"module.exports = {{ transformSync() {{ {throws} }} }};\n"
    return f"{throws}\n"


def _tree(folder: Path, broken: set[str]) -> Path:
    """The folder the check runs in, beside stand-in packages."""
    frontend = folder / "frontend"
    frontend.mkdir()
    shutil.copy(CHECK, frontend / CHECK.name)
    for name in _FINE:
        package = frontend / "node_modules" / name
        package.mkdir(parents=True)
        if name in _ESM:
            meta = {"name": name, "type": "module", "exports": "./index.js"}
        else:
            meta = {"name": name, "main": "index.js"}
        (package / "package.json").write_text(json.dumps(meta), encoding="utf-8")
        (package / "index.js").write_text(_source(name, name in broken), encoding="utf-8")
    return frontend


def _check(folder: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["node", CHECK.name],  # noqa: S607
        cwd=folder,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_the_install_step_ends_by_loading_the_native_parts() -> None:
    step = _install_step()
    # In the same step: one that only installs is what got cached half done.
    assert step.index("npm ci") < step.index("&& node check-ui-tools.mjs")
    # The script is there first, inside the folder that gets node_modules.
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert text.index("COPY deploy/web/check-ui-tools.mjs ./frontend/") < text.index(step)


@needs_node
def test_a_native_part_that_did_not_install_fails_the_step_and_is_named(
    tmp_path: Path,
) -> None:
    done = _check(_tree(tmp_path, broken={"lightningcss", "rollup"}))
    assert done.returncode == 1
    assert done.stdout == ""
    # The first sentence of what the tool said: the rest of rollup's message
    # tells to delete the lockfile.
    assert done.stderr.splitlines() == [
        _MESSAGE[0],
        "  lightningcss: Cannot find module '../lightningcss.linux-arm64-gnu.node'",
        "  rollup: Cannot find module @rollup/rollup-linux-arm64-gnu.",
        *_MESSAGE[1:],
    ]


@needs_node
@pytest.mark.parametrize("name", sorted(_MISSING))
def test_each_native_part_is_asked_for_itself(tmp_path: Path, name: str) -> None:
    # esbuild loads well without its binary, so loading alone finds only three.
    done = _check(_tree(tmp_path, broken={name}))
    assert done.returncode == 1
    assert done.stderr.splitlines()[1].startswith(f"  {name}: ")


@needs_node
def test_the_step_passes_when_every_native_part_installed(tmp_path: Path) -> None:
    done = _check(_tree(tmp_path, broken=set()))
    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")


@needs_node
def test_the_installed_packages_pass_the_check(tmp_path: Path) -> None:
    """The viewer's real packages, with the tools' real APIs."""
    if not (FRONTEND / "node_modules" / "lightningcss").is_dir():
        pytest.skip("the viewer's packages are not installed")
    frontend = tmp_path / "frontend"
    frontend.mkdir()
    shutil.copy(CHECK, frontend / CHECK.name)
    (frontend / "node_modules").symlink_to(FRONTEND / "node_modules", target_is_directory=True)
    done = _check(frontend)
    assert (done.returncode, done.stderr) == (0, "")
