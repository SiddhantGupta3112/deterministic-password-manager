from pydantic import BaseModel, Field, model_validator, ValidationError
from typing import Optional
import yaml
import os
import click
from enum import Enum

YAML_PATH = "config.yaml"


class SecretType(str, Enum):
    PASSWORD = "password"
    PIN = "pin"


class PolicySchema(BaseModel):
    secret_type: SecretType = Field(
        default=SecretType.PASSWORD,
        description="Type of secret to generate.",
    )

    length: int = Field(default=16, ge=4, le=128)

    uppercase: bool = True
    lowercase: bool = True
    digits: bool = True
    special: bool = True

    special_chars: str = "!@#$%^&*"

    max_alpha_sequence: Optional[int] = Field(default=None, ge=1)
    max_digit_sequence: Optional[int] = Field(default=None, ge=1)

    forbidden_chars: list[str] = Field(default_factory=list)

    history_depth: int = Field(default=5, ge=1)

    @model_validator(mode="after")
    def validate_policy_sanity(self) -> "PolicySchema":

        # PIN-specific validation
        if self.secret_type == SecretType.PIN:
            if self.uppercase or self.lowercase or self.special:
                raise ValueError("PIN policies may only contain digits.")
            if not self.digits:
                raise ValueError("PIN policies must have digits enabled.")
            return self

        # PASSWORD validation
        if not any([self.uppercase, self.lowercase, self.digits, self.special]):
            raise ValueError("At least one character set must be enabled.")

        if self.special and not self.special_chars:
            raise ValueError("special_chars cannot be empty when special=True.")

        for char in self.forbidden_chars:
            if char in self.special_chars:
                raise ValueError(
                    f"Character '{char}' cannot be both special and forbidden."
                )

        return self


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------

def _policy_to_dict(policy: PolicySchema) -> dict:
    """
    Dump a PolicySchema to a plain dict safe for yaml.dump / yaml.safe_load.

    Pydantic's model_dump() emits Enum instances when mode='python' (the
    default). yaml.dump serialises those as Python object tags
    (!!python/object/apply:...) which yaml.safe_load then refuses to parse.
    Using mode='json' coerces every value to a JSON-native type — enums
    become their .value strings — so the resulting dict round-trips cleanly
    through yaml.safe_load.
    """
    return policy.model_dump(mode="json")


def _dict_to_policy(data: dict) -> PolicySchema:
    """
    Reconstruct a PolicySchema from a plain dict loaded by yaml.safe_load.

    Handles two legacy cases that can appear in existing config.yaml files:
      1. secret_type stored as a Python-tagged object (old bug) — we can't
         read those at all through safe_load, so this path won't be reached
         for them; callers should treat a yaml.ConstructorError as an unknown
         / corrupt entry and skip or re-create it.
      2. secret_type absent entirely — pre-SecretType policies default to
         PASSWORD, which matches PolicySchema's own default.
    """
    return PolicySchema(**data)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def load_config(config_name: str) -> PolicySchema:
    if not os.path.exists(YAML_PATH):
        raise FileNotFoundError(f"Configuration file {YAML_PATH} not found.")

    with open(YAML_PATH, "r") as f:
        raw_yaml = yaml.safe_load(f)

    if not isinstance(raw_yaml, dict) or config_name not in raw_yaml:
        raise ValueError(f"Preset '{config_name}' not found in configuration.")

    return _dict_to_policy(raw_yaml[config_name])


def get_all_config_names() -> list[str]:
    if not os.path.exists(YAML_PATH):
        raise FileNotFoundError(f"Configuration file {YAML_PATH} not found.")

    with open(YAML_PATH, "r") as f:
        raw_yaml = yaml.safe_load(f)

    if isinstance(raw_yaml, dict):
        return list(raw_yaml.keys())

    return []


def create_new_config(validated_policy: PolicySchema, config_name: str) -> None:
    existing_yaml: dict = {}

    if os.path.exists(YAML_PATH) and os.stat(YAML_PATH).st_size > 0:
        with open(YAML_PATH, "r") as f:
            existing_yaml = yaml.safe_load(f) or {}

    # Use _policy_to_dict so SecretType is stored as "password"/"pin", not a
    # Python object tag that yaml.safe_load would reject on next read.
    existing_yaml[config_name] = _policy_to_dict(validated_policy)

    with open(YAML_PATH, "w") as f:
        yaml.dump(existing_yaml, f, default_flow_style=False, allow_unicode=True)

    click.secho(
        f"\n  ✓ Policy '{config_name}' saved.", fg="green", bold=True
    )