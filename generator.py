from argon2.low_level import hash_secret_raw, Type
import hmac
import hashlib
from policy import PolicySchema
import math
import string


MAX_ITERATIONS = 10000
BYTES_PADDING = 32

import string

def build_charset(policy: PolicySchema) -> str:
    """
    Build the allowed character set from the policy.

    Raises:
        ValueError: If a required character class becomes empty after
                    removing forbidden characters.
    """

    forbidden = set(policy.forbidden_chars)

    charset = ""

    if policy.uppercase:
        uppercase = "".join(
            c for c in string.ascii_uppercase
            if c not in forbidden
        )

        if not uppercase:
            raise ValueError(
                "No uppercase characters remain after applying forbidden characters."
            )

        charset += uppercase

    if policy.lowercase:
        lowercase = "".join(
            c for c in string.ascii_lowercase
            if c not in forbidden
        )

        if not lowercase:
            raise ValueError(
                "No lowercase characters remain after applying forbidden characters."
            )

        charset += lowercase

    if policy.digits:
        digits = "".join(
            c for c in string.digits
            if c not in forbidden
        )

        if not digits:
            raise ValueError(
                "No digit characters remain after applying forbidden characters."
            )

        charset += digits

    if policy.special:
        special = "".join(
            c for c in policy.special_chars
            if c not in forbidden
        )

        if not special:
            raise ValueError(
                "No special characters remain after applying forbidden characters."
            )

        charset += special

    if not charset:
        raise ValueError("Character set is empty.")

    return charset


def derive_seed(
    master: str,
    domain: str,
    counter: int,
) -> bytes:
    """
    Derive a deterministic master seed using Argon2id.
    """

    return hash_secret_raw(
        secret=master.encode(),
        salt=f"{domain}:{counter}".encode(),
        time_cost=3,
        memory_cost=65536,      
        parallelism=1,
        hash_len=64,
        type=Type.ID,
    )
    
def generate_random_bytes(
    seed: bytes,
    candidate: int,
    bytes_needed: int,
) -> bytes:
    """
    Expand the Argon2 seed into an arbitrary number of deterministic
    pseudorandom bytes using HMAC-SHA512.
    """

    random_bytes = bytearray()

    number_blocks = math.ceil(bytes_needed / 64)

    for block in range(number_blocks):

        message = (
            candidate.to_bytes(8, "big")
            + block.to_bytes(8, "big")
        )

        random_bytes.extend(
            hmac.new(
                key=seed,
                msg=message,
                digestmod=hashlib.sha512,
            ).digest()
        )

    return bytes(random_bytes[:bytes_needed])

def generate_candidate(
    random_bytes: bytes,
    charset: str,
    length: int,
) -> str:
    """
    Convert pseudorandom bytes into a candidate password using
    rejection sampling to avoid modulo bias.
    """

    if not charset:
        raise ValueError("Character set cannot be empty.")

    limit = 256 - (256 % len(charset))

    password = []

    for b in random_bytes:

        if b >= limit:
            continue

        password.append(charset[b % len(charset)])

        if len(password) == length:
            return "".join(password)

    raise RuntimeError(
        "Insufficient random bytes generated to construct the password."
    )
    
def validate_required_classes(
    password: str,
    policy: PolicySchema,
) -> bool:

    if policy.uppercase and not any(c.isupper() for c in password):
        return False

    if policy.lowercase and not any(c.islower() for c in password):
        return False

    if policy.digits and not any(c.isdigit() for c in password):
        return False

    if policy.special and not any(c in policy.special_chars for c in password):
        return False

    return True

def validate_alpha_sequences(
    password: str,
    max_sequence: int | None,
) -> bool:

    if max_sequence is None:
        return True

    ascending = 1
    descending = 1

    for i in range(1, len(password)):

        prev = password[i - 1]
        curr = password[i]

        if prev.isalpha() and curr.isalpha():

            prev = prev.lower()
            curr = curr.lower()

            if ord(curr) == ord(prev) + 1:
                ascending += 1
            else:
                ascending = 1

            if ord(curr) == ord(prev) - 1:
                descending += 1
            else:
                descending = 1

            if (
                ascending > max_sequence
                or descending > max_sequence
            ):
                return False

        else:
            ascending = 1
            descending = 1

    return True


def validate_digit_sequences(
    password: str,
    max_sequence: int | None,
) -> bool:

    if max_sequence is None:
        return True

    ascending = 1
    descending = 1

    for i in range(1, len(password)):

        prev = password[i - 1]
        curr = password[i]

        if prev.isdigit() and curr.isdigit():

            prev = int(prev)
            curr = int(curr)

            if curr == prev + 1:
                ascending += 1
            else:
                ascending = 1

            if curr == prev - 1:
                descending += 1
            else:
                descending = 1

            if (
                ascending > max_sequence
                or descending > max_sequence
            ):
                return False

        else:
            ascending = 1
            descending = 1

    return True

def validate_password(
    password: str,
    policy: PolicySchema,
) -> bool:

    if not validate_required_classes(password, policy):
        return False

    if not validate_alpha_sequences(
        password,
        policy.max_alpha_sequence,
    ):
        return False

    if not validate_digit_sequences(
        password,
        policy.max_digit_sequence,
    ):
        return False

    return True

def generate_password(
    master: str,
    domain: str,
    counter: int,
    policy: PolicySchema,
) -> str:
    """
    Generate a deterministic password satisfying the supplied policy.
    """

    seed = derive_seed(master, domain, counter)

    charset = build_charset(policy)

    bytes_needed = policy.length + BYTES_PADDING

    for candidate in range(MAX_ITERATIONS):

        random_bytes = generate_random_bytes(
            seed=seed,
            candidate=candidate,
            bytes_needed=bytes_needed,
        )

        password = generate_candidate(
            random_bytes=random_bytes,
            charset=charset,
            length=policy.length,
        )

        if validate_password(password, policy):
            return password

    raise RuntimeError(
        f"Unable to generate a valid password after {MAX_ITERATIONS} attempts."
    )
    
def generate_pin(
    master: str,
    domain: str,
    counter: int,
    length: int = 6,
    max_digit_sequence: int | None = None,
) -> str:
    """
    Generate a deterministic numeric PIN.
    """

    seed = derive_seed(master, domain, counter)

    charset = "0123456789"

    bytes_needed = length + BYTES_PADDING

    for candidate in range(MAX_ITERATIONS):

        random_bytes = generate_random_bytes(
            seed=seed,
            candidate=candidate,
            bytes_needed=bytes_needed,
        )

        pin = generate_candidate(
            random_bytes=random_bytes,
            charset=charset,
            length=length,
        )

        if validate_digit_sequences(pin, max_digit_sequence):
            return pin

    raise RuntimeError(
        f"Unable to generate a valid PIN after {MAX_ITERATIONS} attempts."
    )