from __future__ import annotations

from pathlib import Path

import click
from pydantic import ValidationError

from .builders import write_all
from .spec import load_spec


def _load(spec_path: str):
    try:
        return load_spec(spec_path)
    except ValidationError as e:
        lines = [f"  {'.'.join(map(str, err['loc']))}: {err['msg']}" for err in e.errors()]
        raise click.ClickException("invalid spec:\n" + "\n".join(lines))


@click.group()
def main() -> None:
    """Generate NemoClaw / OpenShell config from a declarative spec."""


@main.command()
@click.argument("spec_path", type=click.Path(exists=True, dir_okay=False))
def validate(spec_path: str) -> None:
    """Check a spec without writing anything."""
    spec = _load(spec_path)
    click.echo(f"OK: {spec.meta.name} ({len(spec.endpoints)} endpoint(s))")


@main.command()
@click.argument("spec_path", type=click.Path(exists=True, dir_okay=False))
@click.option("-o", "--out", default="out", show_default=True, type=click.Path(path_type=Path))
@click.option("--force", is_flag=True, help="Overwrite existing files.")
def build(spec_path: str, out: Path, force: bool) -> None:
    """Build agent.yaml, policy.yaml, provider.yaml, smoke_test.sh."""
    spec = _load(spec_path)
    try:
        for p in write_all(spec, out, force=force):
            click.echo(f"wrote {p}")
    except FileExistsError as e:
        raise click.ClickException(str(e))
