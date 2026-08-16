import struct
from Crypto.Cipher import AES
from Crypto.PublicKey import ECC
from Crypto.Hash import SHA256
from Crypto.Signature import DSS
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes


# a function to encrypted payload using AES-256-GCM
def encrypt_symmetric(message, master_key):
    try:
        # check and convert if needed the data to bytes
        if isinstance(message, str):
            message = message.encode("utf-8")
        elif not isinstance(message, bytes):
            message = str(message).encode("utf-8")

        # per-message salt so the same plaintext never produces the same ciphertext
        msg_salt = get_random_bytes(16)
        # get only 32 bytes
        message_key = HKDF(master_key, 32, msg_salt, SHA256)

        cipher = AES.new(message_key, AES.MODE_GCM)
        # extract the ciphertext and the tag
        ciphertext, tag = cipher.encrypt_and_digest(message)

        header = struct.pack("!HH", len(cipher.nonce), len(tag))
        binary_payload = header + msg_salt + cipher.nonce + tag + ciphertext

        return {"message": binary_payload, "success": True}
    except Exception as e:
        return {
            "message": "Failed to encrypt the message",
            "success": False,
            "error": str(e),
        }


# a function to respond for a handshake request, return the master_key 
# and the signed controller ephemeral public key
def handshake_respond(agent_ephemeral_pub_pem, controller_static_privkey):
    try:
        controller_eph_key = ECC.generate(curve="P-256")
        controller_eph_pub_pem = controller_eph_key.public_key().export_key(
            format="PEM"
        )

        if isinstance(agent_ephemeral_pub_pem, bytes):
            agent_ephemeral_pub_pem = agent_ephemeral_pub_pem.decode("utf-8")

        agent_eph_pubkey = ECC.import_key(agent_ephemeral_pub_pem)

        # ECDH: raw shared point -> HKDF -> session key
        shared_point = controller_eph_key.d * agent_eph_pubkey.pointQ
        shared_secret = int(shared_point.x).to_bytes(32, byteorder="big")
        master_key = HKDF(shared_secret, 32, b"handshake", SHA256)

        # sign our ephemeral pubkey so the agent can verify it's really us
        controller_eph_pub_bytes = controller_eph_pub_pem.encode("utf8")
        hash_msg = SHA256.new(controller_eph_pub_bytes)
        signer = DSS.new(controller_static_privkey, "fips-186-3")
        signature = signer.sign(hash_msg)

        header = struct.pack("!H", len(controller_eph_pub_bytes))
        binary_payload = header + controller_eph_pub_bytes + signature

        return {"message": binary_payload, "master_key": master_key, "success": True}

    except Exception as e:
        return {"message": f"Handshake response failed: {str(e)}", "success": False}

# a function to decrypt a payload using AES-256-GCM
def decrypt_symmetric(binary_payload, master_key):
    try:
        header_size = struct.calcsize("!HH")
        if len(binary_payload) < header_size:
            # Reject invalid short message
            return {"message": "Payload too short", "success": False}

        header = binary_payload[:header_size]
        len_nonce, len_tag = struct.unpack("!HH", header)

        salt_len = 16
        pos_salt_start = header_size
        pos_nonce_start = pos_salt_start + salt_len

        if len(binary_payload) < pos_nonce_start:
            # Reject invalid short message
            return {"message": "Payload too short for salt", "success": False}

        msg_salt = binary_payload[pos_salt_start:pos_nonce_start]
        message_key = HKDF(master_key, 32, msg_salt, SHA256)

        pos_tag_start = pos_nonce_start + len_nonce
        pos_cipher_start = pos_tag_start + len_tag

        nonce = binary_payload[pos_nonce_start:pos_tag_start]
        tag = binary_payload[pos_tag_start:pos_cipher_start]
        ciphertext = binary_payload[pos_cipher_start:]

        cipher = AES.new(message_key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)

        return {"message": plaintext, "success": True}

    except ValueError as e:
        return {"message": f"Tag verification failed {e}", "success": False}
    except Exception as e:
        return {
            "message": "Failed to decrypt the message",
            "success": False,
            "error": str(e),
        }

# parse agent handshake
def handshake_initiate_parser(binary_payload):
    # parse the raw PEM payload sent by the agent
    try:
        if binary_payload.startswith(b"-----BEGIN"):
            agent_ephemeral_pub_pem = binary_payload.decode("utf8")
            return {"agent_eph_pub_pem": agent_ephemeral_pub_pem, "success": True}
        return {"success": False}
    except Exception as e:
        return {"message": f"Handshake init parse failed: {str(e)}", "success": False}
