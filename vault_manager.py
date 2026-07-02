from vault_models import Vault, VaultEntry
from typing import Any
from policy import load_config, PolicySchema

def get_entry(vault: Vault, domain: str) -> VaultEntry:
    try:
        return vault.entries[domain]
    except KeyError as e:
        raise KeyError(f"Domain '{domain}' not found in vault.") from e
    
def create_entry(
    vault: Vault,
    domain: str,
    policy_name: str,
    username: str | None = None,
    overrides: dict[str, Any] | None = None,
) -> None:

    if domain in vault.entries:
        raise ValueError(f"Domain '{domain}' already exists in vault")

    entry = VaultEntry(
        username=username,
        counter=0,
        history=[],
        policy=policy_name,
        overrides=overrides or {},
    )

    vault.entries[domain] = entry
    
def increment_counter(vault: Vault, domain: str, history_depth: int) -> None:

    if domain not in vault.entries:
        raise ValueError(f"Domain '{domain}' does not exist in vault")

    entry = vault.entries[domain]

    entry.history.append(entry.counter)

    entry.counter += 1

    if len(entry.history) > history_depth:
        del entry.history[0]
        
def get_effective_policy(
    vault_entry: VaultEntry,
    base_policy_name: str
) -> PolicySchema:

    base_policy = load_config(base_policy_name)

    policy_data = base_policy.model_dump()

    for field, value in vault_entry.overrides.items():
        if field not in policy_data:
            raise ValueError(f"Invalid override field: {field}")

        policy_data[field] = value

    return PolicySchema(**policy_data)


def update_entry(
    vault: Vault,
    domain: str,
    *,
    username: str | None = None,
    policy: str | None = None,
    overrides: dict[str, Any] | None = None,
) -> None:

    if domain not in vault.entries:
        raise ValueError(f"Domain '{domain}' does not exist in vault")

    entry = vault.entries[domain]

    if username is not None:
        entry.username = username

    if policy is not None:
        entry.policy = policy

    if overrides is not None:
        entry.overrides.update(overrides)
        
def reset_counter(vault: Vault, domain: str) -> None:

    if domain not in vault.entries:
        raise ValueError(f"Domain '{domain}' does not exist in vault")

    entry = vault.entries[domain]

    entry.counter = 0
    entry.history = []
    
def list_entries(vault: Vault) -> list[str]:

    return list(vault.entries.keys())

def delete_entry(vault: Vault, domain: str) -> None:
 
    if domain not in vault.entries:
        raise ValueError(f"Domain '{domain}' does not exist in vault")

    del vault.entries[domain]
    
def search_entries(vault: Vault, query: str) -> list[str]:
    query = query.lower().strip()

    if not query:
        return list(vault.entries.keys())

    results = []

    for domain, entry in vault.entries.items():
        domain_match = query in domain.lower()

        username_match = (
            entry.username is not None
            and query in entry.username.lower()
        )

        if domain_match or username_match:
            results.append(domain)

    return results