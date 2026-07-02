import os
import sys
import click
import questionary
from getpass import getpass

from pydantic import ValidationError

from vault_models import Vault
from vault_manager import (
    get_entry,
    create_entry,
    update_entry,
    delete_entry,
    reset_counter,
    list_entries,
    search_entries,
    increment_counter,
    get_effective_policy,
)

from policy import (
    load_config,
    get_all_config_names,
    create_new_config,
    PolicySchema,
    SecretType,
)

from vault_crypto import (
    read_vault,
    write_vault,
    generate_key,
    encrypt_vault,
    decrypt_vault,
    serialize_vault,
    deserialize_vault,
)

from generator import generate_password, generate_pin


try:
    import pyperclip as clipboard
    CLIPBOARD = True
except ImportError:
    clipboard = None
    CLIPBOARD = False


VAULT_PATH = "vault.vault"


# =========================================================
# DISPLAY HELPERS
# =========================================================

def divider():
    click.echo(click.style("─" * 42, fg="bright_black"))


def header(title: str):
    click.clear()
    click.echo()
    click.secho(f"  {title}", fg="cyan", bold=True)
    click.echo(click.style("  " + "─" * 38, fg="bright_black"))
    click.echo()


def status_ok(msg: str):
    click.secho(f"  ✓ {msg}", fg="green")


def status_warn(msg: str):
    click.secho(f"  ⚠  {msg}", fg="yellow")


def status_err(msg: str):
    click.secho(f"  ✗ {msg}", fg="red")


def info_row(label: str, value: str, value_color: str = "white"):
    label_str = click.style(f"  {label:<14}", fg="bright_black")
    value_str = click.style(value, fg=value_color)
    click.echo(f"{label_str}{value_str}")


def pause(msg: str = "Press Enter to continue..."):
    click.echo()
    click.echo(click.style(f"  {msg}", fg="bright_black"))
    input()


def _clear_scrollback():
    sys.stdout.write("\033[3J\033[H\033[2J")
    sys.stdout.flush()


def _ask(question, **kwargs):
    result = question(**kwargs).ask()
    if result is None:
        raise _Cancelled()
    return result


class _Cancelled(Exception):
    pass


# Sentinel raised specifically when the user ESCs mid-override collection.
# Distinct from _Cancelled so create_entry_flow can tell the difference
# between "user finished overrides" and "user wants to abort the whole flow".
class _OverrideCancelled(Exception):
    pass


def _safe_get_config_names() -> list[str]:
    try:
        return get_all_config_names()
    except FileNotFoundError:
        return []


def _getpass_with_hint(prompt: str) -> str:
    click.echo(click.style(
        "  (Input is hidden — keystrokes are captured but not displayed)",
        fg="bright_black",
    ))
    return getpass(prompt)


# =========================================================
# SESSION OBJECT
# =========================================================

class VaultSession:
    def __init__(self, vault: Vault, salt: bytes, master: str):
        self.vault = vault
        self.salt = salt
        self._master = master

    def save(self):
        key = generate_key(self._master, self.salt)
        data = serialize_vault(self.vault.model_dump())
        nonce, ciphertext = encrypt_vault(data, key)
        write_vault(self.salt, nonce, ciphertext, VAULT_PATH)

    def get_master(self) -> str:
        return self._master


def _verify_master(session: VaultSession, prompt: str) -> str | None:
    master = _getpass_with_hint(prompt)
    try:
        salt, nonce, ciphertext = read_vault(VAULT_PATH)
        key = generate_key(master, salt)
        decrypt_vault(ciphertext, nonce, key)
        return master
    except Exception:
        return None


# =========================================================
# BOOT + UNLOCK FLOW
# =========================================================

def startup() -> VaultSession:
    click.clear()
    click.echo()
    click.secho("  Deterministic Password Manager", fg="cyan", bold=True)
    divider()

    if not os.path.exists(VAULT_PATH):
        return setup_vault()

    return unlock_vault()


def setup_vault() -> VaultSession:
    click.echo()
    status_warn("No vault found — creating a new one.")
    click.echo()
    click.echo(click.style(
        "  Your master password encrypts the entire vault.\n"
        "  It cannot be recovered. Choose carefully.\n",
        fg="bright_black",
    ))

    while True:
        click.echo(click.style(
            "  (Input is hidden — keystrokes are captured but not displayed)",
            fg="bright_black",
        ))
        master1 = getpass("  Create master password: ")
        master2 = getpass("  Confirm master password: ")

        if master1 != master2:
            status_err("Passwords do not match. Try again.")
            click.echo()
            continue

        if len(master1) < 8:
            status_warn("Password is very short. Consider using a longer passphrase.")

        break

    vault = Vault(entries={})
    salt = os.urandom(16)

    session = VaultSession(vault, salt, master1)
    session.save()

    click.echo()
    status_ok("Vault created and saved.")
    pause()

    return session


def unlock_vault() -> VaultSession:
    click.echo()
    click.echo(click.style(
        "  (Input is hidden — keystrokes are captured but not displayed)",
        fg="bright_black",
    ))
    master = getpass("  Master password: ")

    salt, nonce, ciphertext = read_vault(VAULT_PATH)
    key = generate_key(master, salt)

    try:
        plaintext = decrypt_vault(ciphertext, nonce, key)
    except Exception:
        status_err("Wrong password or corrupted vault.")
        click.echo()
        sys.exit(1)

    vault_dict = deserialize_vault(plaintext)
    vault = Vault.model_validate(vault_dict)

    click.echo()
    status_ok("Vault unlocked.")
    click.echo()

    return VaultSession(vault, salt, master)


# =========================================================
# HOME
# =========================================================

def run_session(session: VaultSession):
    while True:
        entries = list_entries(session.vault)

        header("Vault Home")
        info_row("Entries", str(len(entries)), value_color="cyan")
        click.echo()

        try:
            choice = _ask(
                questionary.select,
                message="  What would you like to do?",
                choices=[
                    "Browse entries",
                    "Search entries",
                    "Add new entry",
                    "Manage policies",
                    questionary.Separator(),
                    "Lock & exit",
                ],
            )
        except _Cancelled:
            break

        if choice == "Browse entries":
            entry_browser(session)
        elif choice == "Search entries":
            search_browser(session)
        elif choice == "Add new entry":
            create_entry_flow(session)
        elif choice == "Manage policies":
            policy_manager(session)
        elif choice == "Lock & exit":
            click.echo()
            status_ok("Vault locked.")
            click.echo()
            break


# =========================================================
# ENTRY BROWSER
# =========================================================

def entry_browser(session: VaultSession):
    while True:
        entries = list_entries(session.vault)

        header("All Entries")

        if not entries:
            status_warn("No entries yet. Add one from the home screen.")
            pause()
            return

        try:
            choice = _ask(
                questionary.select,
                message="  Select an entry:",
                choices=entries + [questionary.Separator(), "← Back"],
            )
        except _Cancelled:
            return

        if choice == "← Back":
            return

        entry_detail(session, choice)


# =========================================================
# SEARCH BROWSER
# =========================================================

def search_browser(session: VaultSession):
    header("Search Entries")

    try:
        query = _ask(questionary.text, message="  Search:")
    except _Cancelled:
        return

    if not query:
        return

    results = search_entries(session.vault, query)

    if not results:
        click.echo()
        status_err(f'No entries match "{query}".')
        pause()
        return

    while True:
        try:
            choice = _ask(
                questionary.select,
                message=f"  {len(results)} result(s):",
                choices=results + [questionary.Separator(), "← Back"],
            )
        except _Cancelled:
            return

        if choice == "← Back":
            return

        entry_detail(session, choice)


# =========================================================
# ENTRY DETAIL
# =========================================================

def entry_detail(session: VaultSession, domain: str):
    revealed_password: str | None = None

    while True:
        try:
            entry = get_entry(session.vault, domain)
            policy = get_effective_policy(entry, entry.policy)
        except (ValidationError, ValueError, KeyError) as e:
            click.echo()
            status_err(f"Could not load entry '{domain}': {e}")
            pause("Press Enter to go back...")
            return

        is_pin = policy.secret_type == SecretType.PIN
        secret_label = "PIN" if is_pin else "Password"

        _clear_scrollback()
        click.echo()
        click.secho(f"  {domain}", fg="cyan", bold=True)
        click.echo(click.style("  " + "─" * 38, fg="bright_black"))
        click.echo()

        info_row("Username", entry.username if entry.username else "—")
        info_row("Policy", entry.policy)
        info_row("Type", secret_label, value_color="yellow" if is_pin else "white")
        info_row("Counter", str(entry.counter))
        click.echo()

        if revealed_password is not None:
            click.echo(click.style(
                f"  {secret_label} in memory — Copy will use it without re-revealing.",
                fg="bright_black",
            ))
            click.echo()

        try:
            action = _ask(
                questionary.select,
                message="  Actions:",
                choices=[
                    f"Reveal {secret_label.lower()}",
                    "Copy username",
                    f"Copy {secret_label.lower()}",
                    questionary.Separator(),
                    "Edit entry",
                    "Manage overrides",
                    questionary.Separator(),
                    f"Rotate {secret_label.lower()}  (increments counter)",
                    "Danger zone…",
                    questionary.Separator(),
                    "← Back",
                ],
            )
        except _Cancelled:
            return

        if action == "← Back":
            return

        elif action == f"Reveal {secret_label.lower()}":
            revealed_password = _reveal_secret(
                session, domain, entry, policy, secret_label
            )

        elif action == "Copy username":
            _copy_username(entry)

        elif action == f"Copy {secret_label.lower()}":
            if revealed_password is None:
                revealed_password = _reveal_secret(
                    session, domain, entry, policy, secret_label,
                    copy_immediately=True,
                )
            else:
                _copy_to_clipboard(revealed_password, secret_label)

        elif action == "Edit entry":
            edit_entry(session, domain)
            revealed_password = None

        elif action == "Manage overrides":
            manage_overrides(session, domain)
            revealed_password = None

        elif action == f"Rotate {secret_label.lower()}  (increments counter)":
            _rotate_password(session, domain, policy, secret_label)
            revealed_password = None

        elif action == "Danger zone…":
            danger_zone(session, domain)
            return


def _reveal_secret(
    session: VaultSession,
    domain: str,
    entry,
    policy,
    secret_label: str,
    copy_immediately: bool = False,
) -> str | None:
    _clear_scrollback()
    click.echo()
    click.secho(f"  {domain}", fg="cyan", bold=True)
    click.echo(click.style("  " + "─" * 38, fg="bright_black"))
    click.echo()

    master = _verify_master(
        session,
        f"  Master password to reveal {secret_label.lower()}: ",
    )

    if master is None:
        click.echo()
        status_err("Incorrect master password.")
        pause("Press Enter to go back...")
        return None

    if policy.secret_type == SecretType.PIN:
        password = generate_pin(master=master, domain=domain, counter=entry.counter,
                            length=policy.length, max_digit_sequence=policy.max_digit_sequence)
    else:
        password = generate_password(master=master, domain=domain,
                                    counter=entry.counter, policy=policy)

    if copy_immediately:
        _clear_scrollback()
        _copy_to_clipboard(password, secret_label)
        return password

    _clear_scrollback()
    click.echo()
    click.secho(f"  {domain}", fg="cyan", bold=True)
    click.echo(click.style("  " + "─" * 38, fg="bright_black"))
    click.echo()
    click.echo(click.style(f"  {secret_label}", fg="bright_black"))
    click.secho(f"  {password}", fg="green", bold=True)
    click.echo()
    divider()
    click.echo()

    input(click.style(
        "  Press Enter when done — screen will clear...", fg="bright_black"
    ))

    _clear_scrollback()
    return password


# -----------------------------
# COPY HELPERS
# -----------------------------

def _copy_username(entry):
    if not entry.username:
        status_err("No username set for this entry.")
    elif CLIPBOARD:
        clipboard.copy(entry.username)
        status_ok("Username copied to clipboard.")
    else:
        click.echo()
        click.echo(click.style("  Username:", fg="bright_black"))
        click.echo(f"  {entry.username}")
    pause()


def _copy_to_clipboard(text: str, label: str = "Value"):
    if CLIPBOARD:
        clipboard.copy(text)
        status_ok(f"{label} copied to clipboard.")
    else:
        click.echo()
        click.echo(click.style(f"  {label}:", fg="bright_black"))
        click.echo(f"  {text}")
    pause()


# -----------------------------
# ROTATE
# -----------------------------

def _rotate_password(session: VaultSession, domain: str, policy, secret_label: str):
    click.echo()
    status_warn(
        f"Rotating generates a new {secret_label.lower()} by incrementing the counter.\n"
        "  The previous value will no longer be derivable (subject to history depth)."
    )
    click.echo()

    try:
        confirm = _ask(
            questionary.confirm,
            message=f"  Rotate {secret_label.lower()} now?",
            default=False,
        )
    except _Cancelled:
        return

    if confirm:
        increment_counter(session.vault, domain, policy.history_depth)
        session.save()
        status_ok(f"Counter incremented. New {secret_label.lower()} is now active.")
        pause()


# =========================================================
# DANGER ZONE
# =========================================================

def danger_zone(session: VaultSession, domain: str):
    header(f"Danger Zone  —  {domain}")

    status_warn("These actions are irreversible.")
    click.echo()

    try:
        action = _ask(
            questionary.select,
            message="  Select action:",
            choices=[
                "Reset counter to 0",
                "Delete this entry",
                questionary.Separator(),
                "← Back (nothing happened)",
            ],
        )
    except _Cancelled:
        return

    if action == "← Back (nothing happened)":
        return

    elif action == "Reset counter to 0":
        click.echo()
        status_warn("This resets the counter to 0, restoring the original password.")

        try:
            confirm = _ask(
                questionary.confirm,
                message="  Reset counter?",
                default=False,
            )
        except _Cancelled:
            return

        if confirm:
            reset_counter(session.vault, domain)
            session.save()
            status_ok("Counter reset.")
            pause()

    elif action == "Delete this entry":
        click.echo()
        status_err("This permanently removes the entry from your vault.")
        click.echo()

        try:
            typed = _ask(
                questionary.text,
                message="  Type the domain name to confirm deletion:",
            )
        except _Cancelled:
            return

        if typed == domain:
            delete_entry(session.vault, domain)
            session.save()
            status_ok(f'"{domain}" deleted.')
            pause()
        else:
            status_warn("Input did not match. Entry was not deleted.")
            pause()


# =========================================================
# CREATE ENTRY
# =========================================================

def create_entry_flow(session: VaultSession):
    header("Add New Entry")

    try:
        while True:
            domain = _ask(questionary.text, message="  Domain:")
            if not domain:
                return

            existing_domains = list_entries(session.vault)
            if domain in existing_domains:
                status_err(f'"{domain}" already exists in your vault. Choose a different name.')
                click.echo()
                continue
            break

        existing = _safe_get_config_names()

        policy_name = _ask(
            questionary.select,
            message="  Password policy:",
            choices=existing + [questionary.Separator(), "Create new policy…"],
        )

        if policy_name == "Create new policy…":
            policy_name = create_new_policy_wizard()
            if not policy_name:
                return

        username = _ask(questionary.text, message="  Username (optional):")

        overrides = {}
        if _ask(
            questionary.confirm,
            message="  Add policy overrides for this entry?",
            default=False,
        ):
            # FIX 2+5: _collect_overrides now raises _OverrideCancelled
            # when the user ESCs mid-collection rather than silently returning
            # whatever was collected so far. We treat that as a full abort.
            try:
                overrides = _collect_overrides(policy_name)
            except _OverrideCancelled:
                click.echo()
                status_warn("Cancelled — no entry created.")
                pause()
                return

    except _Cancelled:
        status_warn("Cancelled — no entry created.")
        pause()
        return

    except KeyboardInterrupt:
        click.echo()
        status_warn("Cancelled — no entry created.")
        pause()
        return

    try:
        base_policy = load_config(policy_name)
        merged = {**base_policy.model_dump(mode="json"), **overrides}
        PolicySchema(**merged)
    except (ValidationError, ValueError) as e:
        click.echo()
        status_err("Entry could not be saved — policy validation failed:")
        click.echo(click.style(f"  {e}", fg="bright_black"))
        pause("Press Enter to go back...")
        return

    try:
        create_entry(
            session.vault,
            domain,
            policy_name,
            username=username or None,
            overrides=overrides,
        )
        session.save()
    except ValueError as e:
        click.echo()
        status_err(str(e))
        pause("Press Enter to go back...")
        return

    click.echo()
    status_ok(f"Entry saved: {domain}")
    click.echo()

    entry_detail(session, domain)


# =========================================================
# EDIT ENTRY
# =========================================================

def edit_entry(session: VaultSession, domain: str):
    entry = get_entry(session.vault, domain)

    header(f"Edit — {domain}")

    existing_policies = _safe_get_config_names()

    try:
        username = _ask(
            questionary.text,
            message="  Username (blank to keep current):",
            default=entry.username or "",
        )

        policy_choice = _ask(
            questionary.select,
            message="  Policy:",
            choices=existing_policies + [questionary.Separator(), "Keep current"],
        )
    except _Cancelled:
        status_warn("Cancelled — entry unchanged.")
        pause()
        return

    update_entry(
        session.vault,
        domain,
        username=username if username else None,
        policy=None if policy_choice == "Keep current" else policy_choice,
    )

    session.save()
    status_ok("Entry updated.")
    pause()


# =========================================================
# OVERRIDES
# =========================================================

_OVERRIDABLE_FIELDS = {
    "length":             "Password length (number)",
    "uppercase":          "Include uppercase letters (true/false)",
    "lowercase":          "Include lowercase letters (true/false)",
    "digits":             "Include digits (true/false)",
    "special":            "Include special characters (true/false)",
    "special_chars":      "Which special characters to allow (string)",
    "max_alpha_sequence": "Max consecutive letters (number or blank)",
    "max_digit_sequence": "Max consecutive digits (number or blank)",
    "forbidden_chars":    "Characters to forbid, comma-separated",
    "history_depth":      "How many old passwords to remember (number)",
}


def manage_overrides(session: VaultSession, domain: str):
    while True:
        entry = get_entry(session.vault, domain)

        try:
            base = load_config(entry.policy)
            base_data = base.model_dump(mode="json")
        except Exception:
            base_data = {}

        header(f"Overrides — {domain}")

        click.echo(click.style(
            "  Overrides adjust one policy field for this entry only.\n"
            "  The shared policy is not changed.\n",
            fg="bright_black",
        ))

        if entry.overrides:
            click.echo(click.style("  Active overrides:", fg="white"))
            for k, v in entry.overrides.items():
                base_val = base_data.get(k, "?")
                click.echo(
                    click.style(f"  {k:<22}", fg="cyan") +
                    click.style(f"{v}", fg="green") +
                    click.style(f"  (policy default: {base_val})", fg="bright_black")
                )
            click.echo()
        else:
            click.echo(click.style(
                "  No overrides — entry uses its policy as-is.", fg="bright_black"
            ))
            click.echo()

        try:
            choice = _ask(
                questionary.select,
                message="  Options:",
                choices=[
                    "Add / edit an override",
                    "Remove an override",
                    questionary.Separator(),
                    "← Back",
                ],
            )
        except _Cancelled:
            return

        if choice == "← Back":
            return
        elif choice == "Add / edit an override":
            _add_override(session, entry, base_data)
        elif choice == "Remove an override":
            _remove_override(session, entry)


def _add_override(session: VaultSession, entry, base_data: dict):
    field_choices = [
        f"{field:<22}  current policy: {base_data.get(field, '?')}"
        for field in _OVERRIDABLE_FIELDS
    ]
    field_choices_map = {
        display: field
        for display, field in zip(field_choices, _OVERRIDABLE_FIELDS)
    }

    try:
        display_choice = _ask(
            questionary.select,
            message="  Which field to override?",
            choices=field_choices + [questionary.Separator(), "← Cancel"],
        )
    except _Cancelled:
        return

    if display_choice == "← Cancel":
        return

    field = field_choices_map[display_choice]
    hint = _OVERRIDABLE_FIELDS[field]
    current_override = entry.overrides.get(field, "")

    try:
        value = _ask(
            questionary.text,
            message=f"  New value for {field}  ({hint}):",
            default=str(current_override) if current_override != "" else "",
        )
    except _Cancelled:
        return

    if not value and value != "0":
        status_warn("No value entered — override not set.")
        pause()
        return

    coerced = _coerce_override_value(field, value)
    if coerced is None:
        status_err(f"Invalid value for {field}.")
        pause()
        return

    try:
        base = load_config(entry.policy)
        merged = {**base.model_dump(mode="json"), **entry.overrides, field: coerced}
        PolicySchema(**merged)
    except (ValidationError, ValueError) as e:
        status_err("Override would make the policy invalid:")
        click.echo(f"  {e}")
        pause()
        return

    entry.overrides[field] = coerced
    session.save()

    click.echo()
    status_ok(f"Override saved: {field} = {coerced}")
    click.echo()
    click.echo(click.style("  Active overrides now:", fg="white"))
    try:
        base = load_config(entry.policy)
        base_data = base.model_dump(mode="json")
    except Exception:
        base_data = {}
    for k, v in entry.overrides.items():
        base_val = base_data.get(k, "?")
        click.echo(
            click.style(f"  {k:<22}", fg="cyan") +
            click.style(f"{v}", fg="green") +
            click.style(f"  (policy default: {base_val})", fg="bright_black")
        )
    pause()


def _remove_override(session: VaultSession, entry):
    if not entry.overrides:
        status_err("No overrides to remove.")
        pause()
        return

    try:
        key_to_remove = _ask(
            questionary.select,
            message="  Select override to remove:",
            choices=list(entry.overrides.keys()) + [questionary.Separator(), "← Cancel"],
        )
    except _Cancelled:
        return

    if key_to_remove == "← Cancel":
        return

    entry.overrides.pop(key_to_remove, None)
    session.save()
    status_ok(f"Override removed: {key_to_remove}")
    pause()


def _coerce_override_value(field: str, raw: str):
    bool_fields = {"uppercase", "lowercase", "digits", "special"}
    int_fields  = {"length", "max_alpha_sequence", "max_digit_sequence", "history_depth"}
    list_fields = {"forbidden_chars"}

    try:
        if field in bool_fields:
            if raw.lower() in ("true", "yes", "1"):
                return True
            if raw.lower() in ("false", "no", "0"):
                return False
            return None

        if field in int_fields:
            stripped = raw.strip()
            if not stripped:
                return None
            return int(stripped)

        if field in list_fields:
            return [c.strip() for c in raw.split(",") if c.strip()]

        return raw

    except (ValueError, TypeError):
        return None


# FIX 2: _collect_overrides now shows a confirmation line after each
# successfully applied override so the user can see it was recorded.
#
# FIX 5: ESC mid-collection now raises _OverrideCancelled instead of
# silently returning partial overrides. The caller (create_entry_flow)
# catches this and aborts the entire entry creation — nothing is saved.
def _collect_overrides(policy_name: str) -> dict:
    overrides = {}

    try:
        base = load_config(policy_name)
        base_data = base.model_dump(mode="json")
    except Exception:
        base_data = {}

    click.echo(click.style(
        "  Add overrides one at a time. Select Done or press ESC to finish.",
        fg="bright_black",
    ))
    click.echo()

    while True:
        # Rebuild choices each iteration so current policy column stays accurate.
        field_choices = [
            f"{field:<22}  current policy: {base_data.get(field, '?')}"
            for field in _OVERRIDABLE_FIELDS
        ]
        field_choices_map = {
            display: field
            for display, field in zip(field_choices, _OVERRIDABLE_FIELDS)
        }

        try:
            display_choice = _ask(
                questionary.select,
                message="  Field to override:",
                choices=field_choices + [questionary.Separator(), "Done — save entry"],
            )
        except _Cancelled:
            # ESC here means the user wants to abort the whole entry creation,
            # not just finish override collection. Signal that upward.
            raise _OverrideCancelled()

        if display_choice == "Done — save entry":
            break

        field = field_choices_map[display_choice]
        hint = _OVERRIDABLE_FIELDS[field]
        current = overrides.get(field, "")

        try:
            value = _ask(
                questionary.text,
                message=f"  Value for {field}  ({hint}):",
                default=str(current) if current != "" else "",
            )
        except _Cancelled:
            # ESC on the value prompt — abort the whole flow too.
            raise _OverrideCancelled()

        coerced = _coerce_override_value(field, value)
        if coerced is None:
            status_err(f"Invalid value for {field} — skipped.")
        else:
            overrides[field] = coerced
            # FIX 2: show confirmation immediately after each override is set.
            status_ok(f"Override queued: {field} = {coerced}")
            click.echo()

    # Show a final summary of everything queued before returning.
    if overrides:
        click.echo(click.style("  Overrides to be applied:", fg="white"))
        for k, v in overrides.items():
            base_val = base_data.get(k, "?")
            click.echo(
                click.style(f"  {k:<22}", fg="cyan") +
                click.style(f"{v}", fg="green") +
                click.style(f"  (policy default: {base_val})", fg="bright_black")
            )
        click.echo()

    return overrides


# =========================================================
# POLICY MANAGER
# =========================================================

def policy_manager(session: VaultSession):
    while True:
        header("Policies")

        names = _safe_get_config_names()

        if not names:
            status_warn("No policies defined yet.")
            click.echo()
        else:
            for name in names:
                try:
                    p = load_config(name)
                    type_tag = click.style(
                        f"[{p.secret_type.value}]",
                        fg="yellow" if p.secret_type == SecretType.PIN else "bright_black",
                    )
                    click.echo(f"  {type_tag}  {name}")
                except Exception:
                    click.echo(f"  {name}")
            click.echo()

        try:
            choice = _ask(
                questionary.select,
                message="  Options:",
                choices=[
                    "Create new policy",
                    questionary.Separator(),
                    "← Back",
                ],
            )
        except _Cancelled:
            return

        if choice == "← Back":
            return
        elif choice == "Create new policy":
            create_new_policy_wizard()


# =========================================================
# POLICY WIZARD
# =========================================================

def create_new_policy_wizard() -> str | None:
    header("Create New Policy")

    try:
        existing_names = _safe_get_config_names()

        while True:
            name = _ask(questionary.text, message="  Policy name:")
            if not name:
                status_err("Policy name cannot be empty.")
                continue
            if name in existing_names:
                status_err(f'A policy named "{name}" already exists. Choose a different name.')
                continue
            break

        secret_type_choice = _ask(
            questionary.select,
            message="  Secret type:",
            choices=["Password", "PIN"],
        )

    except _Cancelled:
        status_warn("Policy creation cancelled.")
        pause()
        return None

    is_pin = secret_type_choice == "PIN"

    if is_pin:
        try:
            length = _ask(questionary.text, message="  PIN length:", default="6")

            click.echo()
            click.echo(click.style(
                "  PINs are digits-only — character set options do not apply.",
                fg="bright_black",
            ))
            click.echo()

            max_digit_sequence = _ask(
                questionary.text,
                message="  Max consecutive identical digits (blank = no limit):",
                default="",
            )

            history_depth = _ask(
                questionary.text,
                message="  PIN history depth:",
                default="5",
            )

        except _Cancelled:
            status_warn("Policy creation cancelled.")
            pause()
            return None

        try:
            policy = PolicySchema(
                secret_type=SecretType.PIN,
                length=int(length),
                uppercase=False,
                lowercase=False,
                digits=True,
                special=False,
                special_chars="",
                max_digit_sequence=(
                    int(max_digit_sequence) if max_digit_sequence.strip() else None
                ),
                history_depth=int(history_depth),
            )

            create_new_config(policy, name)
            click.echo()
            status_ok(f'PIN policy "{name}" created.')
            pause()
            return name

        except (ValidationError, ValueError) as e:
            click.echo()
            status_err("Policy validation failed:")
            click.echo(click.style(str(e), fg="bright_black"))
            click.echo()
            try:
                if _ask(questionary.confirm, message="  Try again?", default=True):
                    return create_new_policy_wizard()
            except _Cancelled:
                pass
            return None

    try:
        length    = _ask(questionary.text,    message="  Password length:", default="16")
        uppercase = _ask(questionary.confirm, message="  Include uppercase letters?", default=True)
        lowercase = _ask(questionary.confirm, message="  Include lowercase letters?", default=True)
        digits    = _ask(questionary.confirm, message="  Include digits?",            default=True)
        special   = _ask(questionary.confirm, message="  Include special characters?", default=True)

        special_chars = ""
        if special:
            special_chars = _ask(
                questionary.text,
                message="  Allowed special characters:",
                default="!@#$%^&*",
            )

        click.echo()
        click.echo(click.style("  Advanced constraints (optional)", fg="bright_black"))

        max_alpha_sequence = _ask(
            questionary.text,
            message="  Max consecutive letters (blank = no limit):",
            default="",
        )

        max_digit_sequence = _ask(
            questionary.text,
            message="  Max consecutive digits (blank = no limit):",
            default="",
        )

        forbidden_raw = _ask(
            questionary.text,
            message="  Forbidden characters, comma-separated (blank = none):",
            default="",
        )

        history_depth = _ask(
            questionary.text,
            message="  Password history depth:",
            default="5",
        )

    except _Cancelled:
        status_warn("Policy creation cancelled.")
        pause()
        return None

    forbidden_chars = (
        [c.strip() for c in forbidden_raw.split(",") if c.strip()]
        if forbidden_raw.strip()
        else []
    )

    try:
        policy = PolicySchema(
            secret_type=SecretType.PASSWORD,
            length=int(length),
            uppercase=uppercase,
            lowercase=lowercase,
            digits=digits,
            special=special,
            special_chars=special_chars,
            max_alpha_sequence=(
                int(max_alpha_sequence) if max_alpha_sequence.strip() else None
            ),
            max_digit_sequence=(
                int(max_digit_sequence) if max_digit_sequence.strip() else None
            ),
            forbidden_chars=forbidden_chars,
            history_depth=int(history_depth),
        )

        create_new_config(policy, name)
        click.echo()
        status_ok(f'Password policy "{name}" created.')
        pause()
        return name

    except (ValidationError, ValueError) as e:
        click.echo()
        status_err("Policy validation failed:")
        click.echo(click.style(str(e), fg="bright_black"))
        click.echo()

        try:
            if _ask(questionary.confirm, message="  Try again?", default=True):
                return create_new_policy_wizard()
        except _Cancelled:
            pass
        return None


# =========================================================
# ENTRY POINT
# =========================================================

@click.group()
def cli():
    pass


@cli.command()
def ui():
    try:
        session = startup()
        run_session(session)
    except KeyboardInterrupt:
        click.echo()
        status_ok("Vault locked.")
        click.echo()
    except Exception as e:
        click.echo()
        status_err(f"Unexpected error: {e}")
        click.echo(click.style(
            "  If this keeps happening, please report it.",
            fg="bright_black",
        ))
        click.echo()
        sys.exit(1)


if __name__ == "__main__":
    cli()