
import os
import sqlite3

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

from database import MASTER_DB

load_dotenv(override=True)

username = os.getenv("SUPERADMIN_USERNAME")
email = os.getenv("SUPERADMIN_EMAIL")
password = os.getenv("SUPERADMIN_PASSWORD")

if not all([username, email, password]):
    raise ValueError("Konfigurasi .env belum lengkap.")

if len(password) < 12:
    raise ValueError("Password minimal 12 karakter.")

conn = sqlite3.connect(str(MASTER_DB))
conn.row_factory = sqlite3.Row

try:
    # Cari akun berdasarkan username atau email
    users = conn.execute("""
        SELECT id, username, email, platform_role
        FROM users
        WHERE username = ? OR email = ?
    """, (username, email)).fetchall()

    # Jika username dan email mengarah
    # ke dua akun berbeda, hentikan proses.
    if len(users) > 1:
        raise ValueError(
            "Username dan email ternyata dimiliki "
            "oleh dua akun berbeda. Periksa master.db."
        )

    password_hash = generate_password_hash(password)

    if len(users) == 1:
        user = users[0]

        print("Akun ditemukan:")
        print("Username:", user["username"])
        print("Email:", user["email"])
        print("Role:", user["platform_role"])

        confirm = input(
            "\nApakah akun ini memang milikmu "
            "dan ingin dijadikan Superadmin? (y/n): "
        )

        if confirm.lower() != "y":
            print("Proses dibatalkan.")
            raise SystemExit(0)

        conn.execute("""
            UPDATE users
            SET username = ?,
                email = ?,
                password_hash = ?,
                platform_role = 'superadmin',
                is_active = 1
            WHERE id = ?
        """, (
            username,
            email,
            password_hash,
            user["id"]
        ))

        print("\nAkun berhasil diperbarui menjadi Superadmin.")

    else:
        conn.execute("""
            INSERT INTO users (
                username,
                email,
                password_hash,
                platform_role,
                is_active
            )
            VALUES (?, ?, ?, 'superadmin', 1)
        """, (username, email, password_hash))

        print("\nAkun Superadmin berhasil dibuat.")

    conn.commit()

except Exception:
    conn.rollback()
    raise

finally:
    conn.close()
