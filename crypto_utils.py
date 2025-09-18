from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidKey


def generate_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


def encrypt_message(public_key, message: str) -> bytes:
    try:
        encrypted = public_key.encrypt(
            message.encode('utf-8'),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return encrypted
    except Exception as e:
        raise Exception(f"Encryption failed: {e}")


def decrypt_message(private_key, encrypted_message: bytes) -> str:
    try:
        decrypted = private_key.decrypt(
            encrypted_message,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return decrypted.decode('utf-8')
    except InvalidKey:
        # This might be a key exchange message, not an encrypted message
        raise InvalidKey("Failed to decrypt - possibly not an encrypted message")
    except Exception as e:
        raise Exception(f"Decryption failed: {e}")


def save_keys(private_key, public_key):
    try:
        with open("private_key.pem", "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))

        with open("public_key.pem", "wb") as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
    except Exception as e:
        print(f"Error saving keys: {e}")


def load_private_key():
    try:
        with open("private_key.pem", "rb") as f:
            return serialization.load_pem_private_key(
                f.read(), 
                password=None,
                backend=default_backend()
            )
    except FileNotFoundError:
        print("Private key file not found. Generating new keys.")
        return generate_keys()[0]
    except Exception as e:
        print(f"Error loading private key: {e}")
        return None


def load_public_key():
    try:
        with open("public_key.pem", "rb") as f:
            return serialization.load_pem_public_key(
                f.read(),
                backend=default_backend()
            )
    except FileNotFoundError:
        print("Public key file not found.")
        return None
    except Exception as e:
        print(f"Error loading public key: {e}")
        return None


def serialize_public_key(public_key) -> str:
    try:
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
    except Exception as e:
        raise Exception(f"Failed to serialize public key: {e}")