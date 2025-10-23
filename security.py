import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, serialization, hashes, hmac
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding

PUBLIC = 1
PRIVATE = 0

# returns random bytes of size
def r_bytes(size: int) -> bytes:
    return os.urandom(size)

# encrypts data with key using the cbc encryption mode
def aes_cbc_encrypt(data: bytes, key: bytes) -> bytes:
    iv = r_bytes(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data) + padder.finalize()
    encrypted_data = encryptor.update(padded_data) + encryptor.finalize()

    return iv + encrypted_data

# decrypts data with key using the cbc encryption mode
def aes_cbc_decrypt(data: bytes, key: bytes) -> bytes:
    iv = data[:16]
    ciphertext = data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    decrypted_data = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    unpadded_data = unpadder.update(decrypted_data) + unpadder.finalize()

    return unpadded_data

# generate asymmetric key pair
def generate_key_pair_bytes() -> tuple:
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return (private_bytes, public_bytes)

# generates hashed data for integrity
def generate_mac(key: bytes, message: bytes) -> bytes:

    hash_data = hmac.HMAC(key, hashes.SHA256())
    hash_data.update(message)
    return hash_data.finalize()

# validates a macf
def is_valid_mac(key: bytes, message: bytes, mac: bytes) -> bool:
    try:
        hash_data = hmac.HMAC(key, hashes.SHA256())
        hash_data.update(message)
        hash_data.verify(mac)
        return True
    except Exception:
        return False

# encrypt data using rsa
def rsa_encrypt(message: bytes, key: bytes) -> bytes:
    
    pub = serialization.load_pem_public_key(key)
    ciphertext = pub.encrypt(
        message,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return ciphertext

# decrypt data using rsa
def rsa_decrypt(message: bytes, key: bytes) -> bytes:
    private_key = serialization.load_pem_private_key(key, password=None)
    plaintext = private_key.decrypt(
        message,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return plaintext