from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Util.Padding import pad, unpad
import os

# --- Fungsi bantu ---
def derive_key(password: str) -> bytes:
    """Ubah password menjadi kunci 256-bit menggunakan SHA-256."""
    return SHA256.new(password.encode()).digest()

def encrypt_file(input_path: str, output_path: str, password: str):
    key = derive_key(password)
    iv = os.urandom(16)  # IV acak 16 byte

    cipher = AES.new(key, AES.MODE_CBC, iv)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

    with open(output_path, "wb") as f:
        f.write(iv + ciphertext)  # Simpan IV di awal file

    print(f"[✓] File berhasil dienkripsi → {output_path}")
    print(f"    Ukuran asli  : {len(plaintext)} bytes")
    print(f"    Ukuran enkripsi: {len(iv + ciphertext)} bytes")

def decrypt_file(input_path: str, output_path: str, password: str):
    key = derive_key(password)

    with open(input_path, "rb") as f:
        data = f.read()

    iv = data[:16]           # Ambil IV dari awal file
    ciphertext = data[16:]   # Sisanya adalah ciphertext

    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"[✓] File berhasil didekripsi → {output_path}")

# --- Main Program ---
if __name__ == "__main__":
    print("=== Aplikasi Enkripsi File AES-256-CBC ===\n")
    print("1. Enkripsi File")
    print("2. Dekripsi File")
    pilihan = input("\nPilih menu (1/2): ").strip()

    if pilihan == "1":
        input_file  = input("Path file input (misal: dokumen.txt): ").strip()
        output_file = input("Path file output (misal: dokumen.enc): ").strip()
        password    = input("Masukkan password: ").strip()
        encrypt_file(input_file, output_file, password)

    elif pilihan == "2":
        input_file  = input("Path file terenkripsi (misal: dokumen.enc): ").strip()
        output_file = input("Path file output (misal: hasil.txt): ").strip()
        password    = input("Masukkan password: ").strip()
        decrypt_file(input_file, output_file, password)

    else:
        print("Pilihan tidak valid.")