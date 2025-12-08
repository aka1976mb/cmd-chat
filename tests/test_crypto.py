import secrets
import pytest
from src.chat_crypto.crypto import CryptoManager

def test_key_serialization():
    crypto_manager = CryptoManager()
    public_key_pem = crypto_manager.serialize_public_key()
    deserialized_public_key = crypto_manager.deserialize_public_key(public_key_pem)
    
    # The deserialized key won't be identical to the original object, but we can compare their PEM representations.
    assert crypto_manager.serialize_public_key(deserialized_public_key) == public_key_pem

def test_symmetric_key_encryption():
    crypto_manager1 = CryptoManager()
    crypto_manager2 = CryptoManager()
    
    symmetric_key = secrets.token_bytes(32) # 32 bytes
    
    encrypted_key = crypto_manager1.encrypt_symmetric_key(symmetric_key, crypto_manager2.public_key)
    decrypted_key = crypto_manager2.decrypt_symmetric_key(encrypted_key)
    
    assert symmetric_key == decrypted_key

def test_message_encryption():
    crypto_manager = CryptoManager()
    symmetric_key = secrets.token_bytes(32) # 32 bytes
    message = "This is a secret message."
    
    encrypted_message = crypto_manager.encrypt_message(message, symmetric_key)
    decrypted_message = crypto_manager.decrypt_message(encrypted_message, symmetric_key)
    
    assert message == decrypted_message
