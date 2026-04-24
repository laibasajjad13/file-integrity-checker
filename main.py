# file integrity checker along with a digital signaature
# it uses SHA-256 adn RSA (public key cryptography)

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding


#  Generating the RSA key pair
def generate_keys():
    # Private key (which is kept as a secret).
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    # Public key (this is used for verification).
    public_key = private_key.public_key()

    return private_key, public_key


# Compute the SHA-256 Hash of File note :that the binary mode prevents OS issues which is good).
def hash_file(file_path):
    digest = hashes.Hash(hashes.SHA256())

    # Read file in binary mode (VERY IMPORTANT for integrity, what we need)
    with open(file_path, "rb") as file:
        while chunk := file.read(4096):
            digest.update(chunk)

    return digest.finalize()


#  Sign the Hash aka the (Digital Signature)

def sign_data(private_key, data_hash):
    signature = private_key.sign(
        data_hash,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    return signature


# 
#  Verify the Signature

def verify_signature(public_key, data_hash, signature):
    try:
        public_key.verify(
            signature,
            data_hash,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


#  the main program

def main():

    print("=== File Integrity Checker ===")

    # Step 1: Get file from user
    file_path = input("Enter file path: ")

    # Step 2: Generate RSA keys
    private_key, public_key = generate_keys()

    # Step 3: the Hash file
    file_hash = hash_file(file_path)
    print("\n✔ SHA-256 hash generated")

    # Step 4: Sign hash
    signature = sign_data(private_key, file_hash)
    print("✔ Digital signature created")

    # Step 5: Verify the signature
    result = verify_signature(public_key, file_hash, signature)

    # Step 6: Output the result
    print("\n=== VERIFICATION RESULT ===")
    if result:
        print("✔ FILE IS INTACT (No tampering detected)")
    else:
        print("✘ FILE TAMPERED OR INVALID SIGNATURE")


# Running the program
if __name__ == "__main__":
    main()

