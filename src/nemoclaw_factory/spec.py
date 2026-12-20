"""The declarative spec (TOML) as validated pydantic models."""
from __future__ import annotations

import re
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    import tomli as tomllib

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
# Exact hostnames only. Wildcards are rejected on purpose (see Spec validator).
HOST_RE = re.compile(r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$")


class Access(str, Enum):
    read_only = "read-only"
    read_write = "read-write"
    full = "full"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")  # typos in the TOML fail loudly


class Meta(Strict):
    name: str
    description: str = ""

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not NAME_RE.match(v):
            raise ValueError("must match ^[a-z][a-z0-9_-]{0,62}$")
        return v


class Agent(Strict):
    harness: str = "nvidia.fabric.openclaw"
    instructions: str = ""


class Endpoint(Strict):
    name: str
    host: str
    port: int = Field(default=443, ge=1, le=65535)
    path: str = "/**"
    access: Access = Access.read_only
    binaries: list[str] = Field(min_length=1)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not NAME_RE.match(v):
            raise ValueError("must match ^[a-z][a-z0-9_-]{0,62}$")
        return v

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        if not HOST_RE.match(v):
            raise ValueError("must be an exact lowercase hostname (no wildcards, no IPs)")
        return v

    @field_validator("binaries")
    @classmethod
    def _bins(cls, v: list[str]) -> list[str]:
        for b in v:
            if not b.startswith("/") or ".." in b.split("/"):
                raise ValueError(f"binary path must be absolute with no '..': {b!r}")
        return v


class Credential(Strict):
    env_var: str
    auth_style: Literal["header", "bearer"] = "bearer"  # bearer = "Authorization: Bearer <token>"
    header_name: str | None = None  # bearer defaults to "Authorization"; header needs it set
    endpoints: list[str] | None = None  # None = bind to every endpoint

    @field_validator("env_var")
    @classmethod
    def _env(cls, v: str) -> str:
        if not ENV_RE.match(v):
            raise ValueError("must look like GITHUB_TOKEN")
        return v

    @model_validator(mode="after")
    def _header_needs_name(self) -> "Credential":
        if not self.header_name:
            if self.auth_style == "bearer":
                self.header_name = "Authorization"  # OpenShell requires a header name for both styles
            else:
                raise ValueError("header_name is required when auth_style = 'header'")
        return self


class Spec(Strict):
    meta: Meta
    agent: Agent = Agent()
    endpoints: list[Endpoint] = Field(min_length=1)
    credential: Credential | None = None

    @model_validator(mode="after")
    def _cross_checks(self) -> "Spec":
        names = [e.name for e in self.endpoints]
        if len(names) != len(set(names)):
            raise ValueError("endpoint names must be unique")
        if self.credential and self.credential.endpoints is not None:
            unknown = set(self.credential.endpoints) - set(names)
            if unknown:
                raise ValueError(f"credential references unknown endpoints: {sorted(unknown)}")
        return self

    def bound_endpoints(self) -> list[Endpoint]:
        """Endpoints the credential may be substituted at."""
        if not self.credential:
            return []
        wanted = self.credential.endpoints
        return [e for e in self.endpoints if wanted is None or e.name in wanted]


def load_spec(path: str | Path) -> Spec:
    with open(path, "rb") as f:
        return Spec.model_validate(tomllib.load(f))
