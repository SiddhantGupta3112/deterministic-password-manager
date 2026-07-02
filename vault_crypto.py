from argon2.low_level import hash_secret_raw, Type
import secrets
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import base64


def serialize_vault(vault: dict) -> bytes:
    
    data_json = json.dumps(vault, sort_keys=True)
    return data_json.encode('utf-8')

def generate_key(master: str, salt: bytes) -> bytes:
    return  hash_secret_raw(
        secret=master.encode(),
        salt=salt,
        time_cost=3,
        memory_cost=65536,      
        parallelism=1,
        hash_len=32,
        type=Type.ID,
    )
    
def encrypt_vault(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    
    return (nonce, ciphertext)

def decrypt_vault(ciphertext: bytes, nonce: bytes, key: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, None)
    
    
def write_vault(salt: bytes, nonce: bytes, ciphertext: bytes, path: str):
    decoded_salt = base64.b64encode(salt).decode('utf-8')
    decoded_nonce = base64.b64encode(nonce).decode('utf-8')
    decoded_ciphertext = base64.b64encode(ciphertext).decode('utf-8')
    
    vault_data = {
        "version" : 1,
        "salt": decoded_salt,
        "nonce": decoded_nonce,
        "ciphertext": decoded_ciphertext
    }
    
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vault_data, f)    
        
def read_vault(path: str) -> tuple[bytes, bytes, bytes]:
    if not os.path.exists(path):   
        raise FileNotFoundError("Vault file not found")
    
    
    with open(path, 'r', encoding="utf-8") as f:
        data = json.load(f)
        if data.get("version") != 1:
            raise ValueError("Unsupported vault version")
        salt = base64.b64decode(data["salt"])
        nonce = base64.b64decode(data["nonce"])
        ciphertext = base64.b64decode(data["ciphertext"])
        
    return salt, nonce, ciphertext

def deserialize_vault(data: bytes) -> dict:
    try:
        json_data = data.decode('utf-8')
        vault = json.loads(json_data)
        return vault
    except json.JSONDecodeError as e:
        raise ValueError("Vault data is corrupted.") from e
    
    
def create_vault(master: str, vault: dict, path: str) -> None:
    """
    Create a new encrypted vault.

    Generates a fresh salt, derives the encryption key,
    encrypts the vault and writes it to disk.
    """

    salt = secrets.token_bytes(16)

    key = generate_key(master, salt)

    plaintext = serialize_vault(vault)

    nonce, ciphertext = encrypt_vault(plaintext, key)

    write_vault(
        salt=salt,
        nonce=nonce,
        ciphertext=ciphertext,
        path=path,
    )
    
def unlock_vault(master: str, path: str) -> dict:
    """
    Unlock an existing vault.

    Returns the decrypted vault dictionary.
    """

    salt, nonce, ciphertext = read_vault(path)

    key = generate_key(master, salt)

    plaintext = decrypt_vault(
        ciphertext=ciphertext,
        nonce=nonce,
        key=key,
    )

    return deserialize_vault(plaintext)

def save_vault(master: str, vault: dict, path: str) -> None:
    """
    Save an updated vault.

    Reuses the existing salt and overwrites the vault file.
    """

    try:
        salt, _, _ = read_vault(path)
    except FileNotFoundError:
        salt = secrets.token_bytes(16)

    key = generate_key(master, salt)

    plaintext = serialize_vault(vault)

    nonce, ciphertext = encrypt_vault(
        plaintext=plaintext,
        key=key,
    )

    write_vault(
        salt=salt,
        nonce=nonce,
        ciphertext=ciphertext,
        path=path,
    )