import mysql.connector
from mysql.connector import Error

def setup_mysql_database():
    print("[*] Connecting to MySQL Server...")
    
    try:
        # 1. Connect to the MySQL server (without specifying a database yet)
        conn = mysql.connector.connect(
            host="localhost",
            user="root",        # Replace with your MySQL username
            password="sicilian7opening"         # Replace with your MySQL password
        )
        cursor = conn.cursor()

        # 2. Create the database if it doesn't exist and select it
        cursor.execute("CREATE DATABASE IF NOT EXISTS virus_dna")
        cursor.execute("USE virus_dna")

        # 3. Create the table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS signatures (
                hash VARCHAR(64) PRIMARY KEY,
                threat_name VARCHAR(255) NOT NULL
            )
        """)

        # 4. Our initial list of Virus DNA
        malware_dna = [
            ("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", "Trojan.Fake.A"),
            ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "Adware.EmptyFile.B"),
            ("48f075d502fb876baf76f575a6c1e193fb93fb0a9862957b9c9dc756f7ef82ec", "Worm.TestVirus.C")
        ]

        # 5. Insert data (MySQL uses INSERT IGNORE instead of INSERT OR IGNORE, and %s instead of ?)
        cursor.executemany("""
            INSERT IGNORE INTO signatures (hash, threat_name) 
            VALUES (%s, %s)
        """, malware_dna)

        conn.commit()
        print("✅ MySQL Database created and populated successfully!")

    except Error as e:
        print(f"🚨 Error connecting to MySQL: {e}")
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

if __name__ == "__main__":
    setup_mysql_database()