from typing import Any

from pydantic import BaseModel, Field, ConfigDict, field_validator


class VaultEntry(BaseModel):
    """
    Metadata stored for a single domain/account.

    No secrets or generated passwords are ever stored.
    """

    model_config = ConfigDict(extra="forbid")

    username: str | None = None

    counter: int = Field(
        default=0,
        ge=0,
        description="Current password generation counter."
    )

    history: list[int] = Field(
        default_factory=list,
        description="Previously used generation counters."
    )

    policy: str = Field(
        description="Name of the base policy defined in policies.yaml."
    )

    overrides: dict[str, Any] = Field(
        default_factory=dict,
        description="Per-entry policy overrides."
    )

    @field_validator("history")
    @classmethod
    def validate_history(cls, history: list[int]) -> list[int]:
        if any(counter < 0 for counter in history):
            raise ValueError("History cannot contain negative counters.")

        if len(history) != len(set(history)):
            raise ValueError("History contains duplicate counters.")

        return history


class Vault(BaseModel):
    """
    Complete decrypted vault.

    Maps domain names to vault entries.
    """

    model_config = ConfigDict(extra="forbid")

    entries: dict[str, VaultEntry] = Field(default_factory=dict)