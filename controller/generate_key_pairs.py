from Crypto.PublicKey import ECC
from log import log_success, log_error

def generate_key_pairs():
    key = ECC.generate(curve='P-256')
    priv_key = key.export_key(format='PEM')
    pub_key = key.public_key().export_key(format='PEM')
    
    try:
        with open('public_key.pem', 'wt') as file:
            file.write(pub_key)
        
        with open('private_key.pem', 'wt') as file:
            file.write(priv_key)
        
        log_success("Controller keys written to private_key.pem and public_key.pem.")
    except Exception as e:
        log_error(f"ECC key generation failed:\n{e}")
